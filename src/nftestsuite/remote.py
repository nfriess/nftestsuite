"""SSH access to the device under test (via paramiko).

Files are uploaded with 'cat > file' over an exec channel rather than SFTP,
because OpenWRT's dropbear usually has no sftp-server installed.

The test suite script is not run as the SSH command itself.  Loading a
firewall can briefly cut the network, which can kill the SSH connection; a
script whose output is the connection would then die with it (on SIGPIPE).
Instead the script is started detached on the device, writing to a log file,
and the runner follows that log over short SSH commands, reconnecting if the
connection is lost.
"""

from __future__ import annotations

import logging
import posixpath
import shlex
import socket
import time
from collections.abc import Callable
from pathlib import Path

import paramiko

from .exitcodes import ExitCode
from .scriptgen import REMOTE_PIDFILE

log = logging.getLogger(__name__)

# Files on the device for a detached run
REMOTE_LOG = "/tmp/nftestsuite.log"          # the script's output
REMOTE_STATUS = "/tmp/nftestsuite.status"    # its exit status, written when it ends
REMOTE_RUNNER_PID = "/tmp/nftestsuite.runner.pid"

COMMAND_TIMEOUT = 15      # seconds before a remote command counts as a lost connection
POLL_INTERVAL = 0.5       # seconds between log polls
RECONNECT_WINDOW = 300    # seconds to keep trying to reconnect before giving up
RECONNECT_DELAY = 2       # seconds between reconnect attempts


class RemoteError(Exception):
    pass


class ConnectionLost(RemoteError):
    pass


class Device:
    def __init__(self, host: str, port: int, username: str, password: str | None):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self._client: paramiko.SSHClient | None = None

    def __enter__(self) -> Device:
        self.connect()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def connect(self) -> None:
        log.info("Connecting to %s@%s:%d", self.username, self.host, self.port)
        client = paramiko.SSHClient()
        client.load_system_host_keys()
        # Test devices are frequently reflashed; warn on unknown keys rather
        # than refusing.  A *changed* known key still fails.
        client.set_missing_host_key_policy(paramiko.WarningPolicy())
        use_keys = self.password is None
        try:
            client.connect(
                self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                look_for_keys=use_keys,
                allow_agent=use_keys,
                timeout=15,
                banner_timeout=15,
                auth_timeout=15,
            )
        except paramiko.AuthenticationException as e:
            client.close()
            raise RemoteError(f"authentication to {self.username}@{self.host} failed: {e}") from e
        except (paramiko.SSHException, OSError, EOFError) as e:
            client.close()
            raise ConnectionLost(f"cannot connect to {self.host}:{self.port}: {e}") from e
        transport = client.get_transport()
        if transport is not None:
            transport.set_keepalive(5)
        self._client = client
        log.debug("Connected to %s", self.host)

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def _exec(self, command: str, timeout: float | None) -> paramiko.Channel:
        if self._client is None:
            raise ConnectionLost("not connected")
        log.debug("Executing on device: %s", command)
        try:
            transport = self._client.get_transport()
            if transport is None or not transport.is_active():
                raise ConnectionLost("the SSH connection is closed")
            chan = transport.open_session(timeout=timeout)
            chan.set_combine_stderr(True)
            chan.settimeout(timeout)
            chan.exec_command(command)
        except ConnectionLost:
            raise
        except (paramiko.SSHException, OSError, EOFError) as e:
            raise ConnectionLost(f"could not run a command on the device: {e or type(e).__name__}") from e
        return chan

    @staticmethod
    def _finish(chan: paramiko.Channel, timeout: float | None, what: str) -> tuple[int, bytes]:
        """Read a channel's output to EOF, then its exit status."""
        try:
            output = b"".join(iter(lambda: chan.recv(65536), b""))
        except socket.timeout as e:
            chan.close()
            raise ConnectionLost(f"no response from the device while {what}") from e
        except (paramiko.SSHException, OSError, EOFError) as e:
            chan.close()
            raise ConnectionLost(f"connection lost while {what}: {e}") from e
        if not chan.status_event.wait(timeout):
            chan.close()
            raise ConnectionLost(f"no exit status from the device while {what}")
        status = chan.recv_exit_status()
        chan.close()
        if status < 0:
            raise ConnectionLost(f"connection closed without an exit status while {what}")
        return status, output

    def run_bytes(self, command: str, timeout: float | None = COMMAND_TIMEOUT) -> tuple[int, bytes]:
        """Run a short command; return (exit status, combined output)."""
        chan = self._exec(command, timeout)
        chan.shutdown_write()
        return self._finish(chan, timeout, "running a command")

    def run(self, command: str, timeout: float | None = COMMAND_TIMEOUT) -> tuple[int, str]:
        status, output = self.run_bytes(command, timeout)
        return status, output.decode(errors="replace")

    def upload(self, data: bytes, destination: str, mode: int = 0o644) -> None:
        dest = shlex.quote(destination)
        directory = shlex.quote(posixpath.dirname(destination) or "/")
        what = f"uploading {destination}"
        chan = self._exec(f"mkdir -p {directory} && cat > {dest} && chmod {mode:o} {dest}", COMMAND_TIMEOUT)
        try:
            chan.sendall(data)
            chan.shutdown_write()
        except socket.timeout as e:
            chan.close()
            raise ConnectionLost(f"no response from the device while {what}") from e
        except (paramiko.SSHException, OSError, EOFError) as e:
            chan.close()
            raise ConnectionLost(f"connection lost while {what}: {e}") from e
        status, output = self._finish(chan, COMMAND_TIMEOUT, what)
        if status != 0:
            raise RemoteError(f"failed to upload {destination} (exit status {status}): {output.decode(errors='replace').strip()}")
        log.debug("Uploaded %d bytes to %s (mode %o)", len(data), destination, mode)

    def upload_file(self, source: Path, destination: str) -> None:
        try:
            data = source.read_bytes()
            mode = source.stat().st_mode & 0o777
        except OSError as e:
            raise RemoteError(f"cannot read {source}: {e}") from e
        self.upload(data, destination, mode)

    def stop_script(self) -> None:
        """Send SIGTERM to the running test suite script so it cleans up."""
        pidfile = shlex.quote(REMOTE_PIDFILE)
        try:
            status, output = self.run(f'pid=$(cat {pidfile}) && kill -TERM "$pid"')
        except RemoteError as e:
            log.error("Could not signal the remote script: %s", e)
            return
        if status != 0:
            log.error("Could not signal the remote script (exit status %d): %s", status, output.strip())

    def start_script(self, path: str) -> None:
        """Start a script detached from the SSH session.

        Its output goes to REMOTE_LOG and, once it has exited for whatever
        reason, a wrapper writes its exit status to REMOTE_STATUS.  setsid
        (when available) puts it in its own session, and HUP is ignored, so
        a dropped SSH connection cannot stop it.
        """
        wrapper = (
            "trap '' HUP; "
            f"echo $$ > {shlex.quote(REMOTE_RUNNER_PID)}; "
            f"sh {shlex.quote(path)}; "
            f"echo $? > {shlex.quote(REMOTE_STATUS)}"
        )
        files = " ".join(shlex.quote(f) for f in (REMOTE_LOG, REMOTE_STATUS, REMOTE_RUNNER_PID))
        command = (
            f"rm -f {files}; "
            "if command -v setsid >/dev/null 2>&1; then SETSID=setsid; else SETSID=; fi; "
            f"cd / && $SETSID sh -c {shlex.quote(wrapper)} </dev/null >{shlex.quote(REMOTE_LOG)} 2>&1 &"
        )
        status, output = self.run(command)
        if status != 0:
            raise RemoteError(f"failed to start {path} (exit status {status}): {output.strip()}")
        log.debug("Started %s detached; output in %s", path, REMOTE_LOG)

    def _poll(self, offset: int) -> tuple[str, bool, bytes]:
        """Return (exit status or '', runner alive?, log bytes after offset).

        The status and liveness are checked before the log is read, so when
        a status is returned the log data includes all of the output.
        """
        command = (
            f"s=$(cat {shlex.quote(REMOTE_STATUS)} 2>/dev/null); "
            f"p=$(cat {shlex.quote(REMOTE_RUNNER_PID)} 2>/dev/null); "
            'a=0; if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then a=1; fi; '
            'echo "$s $a"; '
            f"tail -c +{offset + 1} {shlex.quote(REMOTE_LOG)} 2>/dev/null"
        )
        _, output = self.run_bytes(command)
        header, _, data = output.partition(b"\n")
        fields = header.decode(errors="replace").split()
        if len(fields) == 2:
            return fields[0], fields[1] == "1", data
        return "", fields[0] == "1" if fields else False, data

    def _reconnect(self) -> None:
        """Keep trying to reconnect for up to RECONNECT_WINDOW seconds."""
        self.close()
        deadline = time.monotonic() + RECONNECT_WINDOW
        while True:
            time.sleep(RECONNECT_DELAY)
            try:
                self.connect()
                log.info("Reconnected to %s, resuming the script's output", self.host)
                return
            except ConnectionLost as e:
                if time.monotonic() >= deadline:
                    raise ConnectionLost(
                        f"could not reconnect to {self.host} within {RECONNECT_WINDOW} seconds: {e}. "
                        f"The test suite may still be running on the device; its output is in {REMOTE_LOG} "
                        f"and its exit status will be in {REMOTE_STATUS}"
                    ) from e
                log.debug("Reconnect failed: %s", e)

    def follow_script(self, on_line: Callable[[str], None]) -> int:
        """Follow a script started with start_script until it exits.

        Passes each line of its output to on_line and returns its exit
        status.  Reconnects if the SSH connection is lost.  The first Ctrl-C
        asks the script to stop and clean up (its output keeps coming); a
        second Ctrl-C stops following it.
        """
        offset = 0
        buffer = b""
        interrupted = False
        gone_without_status = 0
        while True:
            try:
                try:
                    status, alive, data = self._poll(offset)
                except ConnectionLost as e:
                    log.warning("Lost the connection to %s (%s); reconnecting...", self.host, e)
                    self._reconnect()
                    continue
                offset += len(data)
                buffer += data
                *lines, buffer = buffer.split(b"\n")
                for line in lines:
                    on_line(line.decode(errors="replace").rstrip("\r"))
                if status:
                    if buffer:
                        on_line(buffer.decode(errors="replace").rstrip("\r"))
                    try:
                        return int(status)
                    except ValueError:
                        raise RemoteError(f"unexpected exit status {status!r} in {REMOTE_STATUS}") from None
                if not alive:
                    # The status may be written just after the liveness check;
                    # only give up if it is still missing on the next poll.
                    gone_without_status += 1
                    if gone_without_status > 2:
                        raise RemoteError(f"the test suite script stopped without recording an exit status (see {REMOTE_LOG})")
                time.sleep(POLL_INTERVAL)
            except KeyboardInterrupt:
                if interrupted:
                    return self._abandon()
                interrupted = True
                try:
                    log.warning("Interrupted: asking the remote script to stop and clean up (Ctrl-C again to stop waiting)")
                    self.stop_script()
                except KeyboardInterrupt:
                    return self._abandon()

    @staticmethod
    def _abandon() -> int:
        log.error(
            "Interrupted again: no longer following the remote script. It may still be running; "
            "its output is in %s on the device", REMOTE_LOG,
        )
        return ExitCode.INTERRUPTED
