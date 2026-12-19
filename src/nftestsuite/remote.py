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
from dataclasses import dataclass
from pathlib import Path

import paramiko

from .exitcodes import ExitCode
from .scriptgen import REMOTE_PIDFILE

log = logging.getLogger(__name__)



@dataclass(frozen=True)
class RemoteRun:
    """The files on the device for one kind of detached run."""

    what: str          # for messages, e.g. "the test suite"
    log: str           # the script's output
    status: str        # its exit status, written when it ends
    runner_pid: str    # the wrapper's PID, to tell whether it is still running
    stoppable: bool    # does SIGTERM make the script stop (and clean up)?


TESTSUITE_RUN = RemoteRun("the test suite", "/tmp/nftestsuite.log", "/tmp/nftestsuite.status",
                          "/tmp/nftestsuite.runner.pid", stoppable=True)
# --cleanup: its own files, so the log of the --prevent-cleanup run it cleans
# up after is kept.  The cleanup script ignores SIGTERM: stopping half way
# would only leave more to clean up.
CLEANUP_RUN = RemoteRun("the cleanup", "/tmp/nftestsuite-cleanup.log", "/tmp/nftestsuite-cleanup.status",
                        "/tmp/nftestsuite-cleanup.runner.pid", stoppable=False)

COMMAND_TIMEOUT = 15      # seconds before a remote command counts as a lost connection
POLL_INTERVAL = 0.5       # seconds between log polls
RECONNECT_WINDOW = 300    # seconds to keep trying to reconnect before giving up
RECONNECT_DELAY = 2       # seconds between reconnect attempts


class RemoteError(Exception):
    pass


class ConnectionLost(RemoteError):
    pass


class Device:
    def __init__(self, host: str, port: int, username: str, password: str | None, sudo: bool = False):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        # Prefix for the commands that need root: the scripts themselves and
        # signals to them.  'sudo: true' in the configuration, for an SSH user
        # other than root; -n: fail rather than wait for a password prompt.
        self.privileged = "sudo -n " if sudo else ""
        self._client: paramiko.SSHClient | None = None
        self._run = TESTSUITE_RUN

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

    def check_sudo(self) -> None:
        """With sudo, check that it works without a password (there is no terminal to ask on)."""
        if not self.privileged:
            return
        status, output = self.run("sudo -n true")
        if status != 0:
            raise RemoteError(
                f"'sudo: true' is set, but sudo -n does not work for {self.username} on {self.host} "
                f"(exit status {status}: {output.strip()}). The scripts run without a terminal, so "
                f"{self.username} needs passwordless sudo (NOPASSWD in sudoers), or connect as root instead"
            )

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
            status, output = self.run(f'pid=$(cat {pidfile}) && {self.privileged}kill -TERM "$pid"')
        except RemoteError as e:
            log.error("Could not signal the remote script: %s", e)
            return
        if status != 0:
            log.error("Could not signal the remote script (exit status %d): %s", status, output.strip())

    def start_script(self, path: str, run: RemoteRun = TESTSUITE_RUN) -> None:
        """Start a script detached from the SSH session.

        Its output goes to run.log and, once it has exited for whatever
        reason, a wrapper writes its exit status to run.status.  setsid
        (when available) puts it in its own session, and HUP is ignored, so
        a dropped SSH connection cannot stop it.  follow_script follows it.
        With sudo, only the script runs as root: the wrapper, and so the
        log, status and PID files, stay the SSH user's.
        """
        self._run = run
        wrapper = (
            "trap '' HUP; "
            f"echo $$ > {shlex.quote(run.runner_pid)}; "
            f"{self.privileged}sh {shlex.quote(path)}; "
            f"echo $? > {shlex.quote(run.status)}"
        )
        files = " ".join(shlex.quote(f) for f in (run.log, run.status, run.runner_pid))
        command = (
            f"rm -f {files}; "
            "if command -v setsid >/dev/null 2>&1; then SETSID=setsid; else SETSID=; fi; "
            # The redirections are on the subshell, so no process left
            # running holds the SSH channel's output open.  (bash, a common
            # login shell on Linux, would otherwise keep a backgrounded
            # 'cd / && ...' list as a subshell with the channel's stdout,
            # and the SSH command would not return until the script ended.)
            f"( cd / && exec $SETSID sh -c {shlex.quote(wrapper)} ) </dev/null >{shlex.quote(run.log)} 2>&1 &"
        )
        status, output = self.run(command)
        if status != 0:
            raise RemoteError(f"failed to start {path} (exit status {status}): {output.strip()}")
        log.debug("Started %s detached; output in %s", path, run.log)

    def _poll(self, offset: int) -> tuple[str, bool, bytes]:
        """Return (exit status or '', runner alive?, log bytes after offset).

        The status and liveness are checked before the log is read, so when
        a status is returned the log data includes all of the output.
        """
        run = self._run
        command = (
            f"s=$(cat {shlex.quote(run.status)} 2>/dev/null); "
            f"p=$(cat {shlex.quote(run.runner_pid)} 2>/dev/null); "
            'a=0; if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then a=1; fi; '
            'echo "$s $a"; '
            f"tail -c +{offset + 1} {shlex.quote(run.log)} 2>/dev/null"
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
                        f"{self._run.what.capitalize()} may still be running on the device; its output is in "
                        f"{self._run.log} and its exit status will be in {self._run.status}"
                    ) from e
                log.debug("Reconnect failed: %s", e)

    def follow_script(self, on_line: Callable[[str], None]) -> int:
        """Follow a script started with start_script until it exits.

        Passes each line of its output to on_line and returns its exit
        status.  Reconnects if the SSH connection is lost.  The first Ctrl-C
        asks the script to stop and clean up (its output keeps coming), unless
        the script cannot be stopped (the cleanup); a second Ctrl-C stops
        following it.
        """
        run = self._run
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
                        raise RemoteError(f"unexpected exit status {status!r} in {run.status}") from None
                if not alive:
                    # The status may be written just after the liveness check;
                    # only give up if it is still missing on the next poll.
                    gone_without_status += 1
                    if gone_without_status > 2:
                        raise RemoteError(f"the script for {run.what} stopped without recording an exit status (see {run.log})")
                time.sleep(POLL_INTERVAL)
            except KeyboardInterrupt:
                if interrupted:
                    return self._abandon()
                interrupted = True
                if not run.stoppable:
                    log.warning("Interrupted: %s is not stopped half way, it carries on on the device "
                                "(Ctrl-C again to stop waiting for it)", run.what)
                    continue
                try:
                    log.warning("Interrupted: asking the remote script to stop and clean up (Ctrl-C again to stop waiting)")
                    self.stop_script()
                except KeyboardInterrupt:
                    return self._abandon()

    def _abandon(self) -> int:
        log.error(
            "Interrupted again: no longer following the remote script. It may still be running; "
            "its output is in %s on the device", self._run.log,
        )
        return ExitCode.INTERRUPTED
