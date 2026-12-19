"""Command line entry point: python -m nftestsuite"""

from __future__ import annotations

import argparse
import logging
import re
import shlex
import sys
from pathlib import Path
from typing import TextIO

from .config import ConfigError, TestSuiteConfig, load_config, load_testcases, select_testcases
from .exitcodes import ExitCode, describe
from .remote import CLEANUP_RUN, TESTSUITE_RUN, ConnectionLost, Device, RemoteError, RemoteRun
from .scriptgen import (
    REMOTE_CLEANUP_SCRIPT_PATH,
    REMOTE_PIDFILE,
    REMOTE_SCRIPT_PATH,
    generate_cleanup_script,
    generate_script,
)
from .testgen import (
    REMOTE_TESTCASE_DIR,
    TESTCASE_LIB_NAME,
    TESTCASE_LIB_PATH,
    generate_testcase_script,
    testcase_filename,
)

LOG_FORMAT = "[%(asctime)s] [ %(levelname)s ] %(message)s"
LOG_DATEFMT = "%Y-%m-%d %H:%M:%S"

# Matches a line logged by the generated script: [timestamp] [ LEVEL ] message
_DEVICE_LOG_RE = re.compile(r"^\[[^\]]*\] \[ ([A-Z]+) \] (.*)$")

CLEANUP_SCRIPT_NAME = "cleanup.sh"  # --cleanup: written next to --output

log = logging.getLogger("nftestsuite")
device_log = logging.getLogger("nftestsuite.device")


# Control characters other than tab and newline: C0, DEL and C1 (e.g. ESC, CR,
# and the 8-bit CSI 0x9b).  Output from the device (hook commands, netcat,
# ping, ...) is relayed to the user's terminal, and a terminal acts on control
# sequences: a query such as "ESC [ 6 n" (cursor position) makes it type its
# answer ("ESC [ 41;125R") into the shell after nftestsuite exits.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _show_control(match: re.Match[str]) -> str:
    """Make a control character visible, as cat -v does: ESC is ^[, DEL is ^?"""
    code = ord(match.group())
    if code < 0x20:
        return "^" + chr(code + 0x40)
    if code == 0x7F:
        return "^?"
    return f"\\x{code:02x}"


class TerminalSafeFormatter(logging.Formatter):
    """A formatter whose output cannot control the terminal it is written to."""

    def format(self, record: logging.LogRecord) -> str:
        return _CONTROL_RE.sub(_show_control, super().format(record))


def setup_logging(verbose: bool) -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(TerminalSafeFormatter(LOG_FORMAT, LOG_DATEFMT))
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO, handlers=[handler])
    # paramiko is very chatty at DEBUG level
    logging.getLogger("paramiko").setLevel(logging.WARNING)


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="nftestsuite", description="Run a netfilter test suite on an OpenWRT device.")
    parser.add_argument("-c", "--config", type=Path, default=Path("conf/testsuite.yaml"),
                        help="test suite configuration (default: %(default)s)")
    parser.add_argument("-t", "--tests", action="append", metavar="LIST",
                        help="run only these test cases: a comma-separated list of test case names (NAME runs "
                             "NAME.yaml from the test case directory) and/or paths to test case files (any "
                             "entry containing a '/', e.g. ./mine.yaml); may be given more than once")
    parser.add_argument("-o", "--output", type=Path, default=Path("build/testsuite.sh"),
                        help="where to write the generated script locally (default: %(default)s); "
                             "the device output is saved alongside it with a .log suffix, and the test case "
                             "scripts in a 'testcases' directory next to it (with --cleanup, the cleanup "
                             f"script is written next to it as {CLEANUP_SCRIPT_NAME})")
    parser.add_argument("-x", "--stop-on-failure", action="store_true",
                        help="stop at the first failed test (probe) instead of running every test case")
    parser.add_argument("--prevent-cleanup", action="store_true",
                        help="skip all cleanup at the end of the run and leave the device as it is, for "
                             "inspection; clean up later with --cleanup")
    parser.add_argument("--cleanup", action="store_true",
                        help="run no tests: only clean up what a run with --prevent-cleanup left behind "
                             "(use the same configuration)")
    parser.add_argument("-n", "--dry-run", action="store_true",
                        help="only generate the script, do not connect to the device")
    parser.add_argument("-v", "--verbose", action="store_true", help="enable debug logging")
    args = parser.parse_args(argv)
    if args.cleanup:
        if args.prevent_cleanup:
            parser.error("--cleanup and --prevent-cleanup cannot be used together")
        if args.stop_on_failure:
            parser.error("-x/--stop-on-failure cannot be used with --cleanup, which runs no tests")
        if args.tests is not None:
            parser.error("-t/--tests cannot be used with --cleanup, which runs no tests")
    return args


def relay_device_line(line: str, raw_log: TextIO) -> None:
    """Save a line of script output and re-log it through Python logging."""
    raw_log.write(line + "\n")
    raw_log.flush()
    match = _DEVICE_LOG_RE.match(line)
    if match:
        level = logging.getLevelNamesMapping().get(match.group(1), logging.INFO)
        device_log.log(level, match.group(2))
    elif line:
        # Unformatted output, e.g. from a hook command
        device_log.info(line)


def run_on_device(
    config: TestSuiteConfig,
    script: str,
    script_path: str,
    run: RemoteRun,
    log_path: Path,
    testcase_lib: str | None = None,
    testcase_scripts: dict[str, str] | None = None,
) -> int:
    """Upload the files and a script, run it detached and follow its output.

    Test cases are uploaded only for a test suite run (testcase_scripts given);
    the configured files are always uploaded, as hooks may need them.
    """
    try:
        device = Device(config.host, config.port, config.username, config.password, config.sudo)
        device.connect()
    except RemoteError as e:
        log.error("%s", e)
        return ExitCode.CONNECTION_ERROR

    with device:
        # Refuse before touching the device if a run (or cleanup) is already
        # in progress: wiping its test case directory would break it.
        pidfile = shlex.quote(REMOTE_PIDFILE)
        try:
            device.check_sudo()
        except ConnectionLost as e:
            log.error("%s", e)
            return ExitCode.CONNECTION_ERROR
        except RemoteError as e:
            log.error("%s", e)
            return ExitCode.CONFIG_ERROR
        try:
            # With sudo the script runs as root, and an unprivileged kill -0
            # fails on it (EPERM) even when it is running.
            status, _ = device.run(f'[ -f {pidfile} ] && {device.privileged}kill -0 "$(cat {pidfile})" 2>/dev/null')
        except RemoteError as e:
            log.error("%s", e)
            return ExitCode.CONNECTION_ERROR
        if status == 0:
            log.error("Another test suite run or cleanup is already in progress on %s", config.host)
            return ExitCode.ALREADY_RUNNING

        try:
            for f in config.files:
                log.info("Copying %s to %s:%s", f.source, config.host, f.destination)
                device.upload_file(f.source, f.destination)
            if testcase_scripts is not None:
                tcdir = shlex.quote(REMOTE_TESTCASE_DIR)
                log.info("Recreating %s:%s", config.host, REMOTE_TESTCASE_DIR)
                status, output = device.run(f"rm -rf {tcdir} && mkdir -p {tcdir}")
                if status != 0:
                    raise RemoteError(f"failed to recreate {REMOTE_TESTCASE_DIR} (exit status {status}): {output.strip()}")
                dest = f"{REMOTE_TESTCASE_DIR}/{TESTCASE_LIB_NAME}"
                log.info("Copying test case functions to %s:%s", config.host, dest)
                device.upload((testcase_lib or "").encode(), dest, 0o644)
                for filename, content in testcase_scripts.items():
                    dest = f"{REMOTE_TESTCASE_DIR}/{filename}"
                    log.info("Copying test case %s to %s:%s", filename, config.host, dest)
                    device.upload(content.encode(), dest, 0o755)
            log.info("Copying generated script to %s:%s", config.host, script_path)
            device.upload(script.encode(), script_path, 0o755)
        except RemoteError as e:
            log.error("%s", e)
            return ExitCode.UPLOAD_ERROR

        log.info("Starting %s on %s (device output saved to %s)", script_path, config.host, log_path)
        try:
            device.start_script(script_path, run)
            with log_path.open("w") as raw_log:
                status = device.follow_script(lambda line: relay_device_line(line, raw_log))
        except RemoteError as e:
            log.error("%s", e)
            return ExitCode.CONNECTION_ERROR

    what = "Test suite run" if run is TESTSUITE_RUN else "Cleanup"
    if status == ExitCode.SUCCESS:
        log.info("%s succeeded", what)
    else:
        log.error("%s failed with exit code %d: %s", what, status, describe(status))
    return status


def cleanup(args: argparse.Namespace, config: TestSuiteConfig) -> int:
    """--cleanup: generate the cleanup script and run it on the device."""
    script = generate_cleanup_script(config)
    path = args.output.parent / CLEANUP_SCRIPT_NAME
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(script)
        path.chmod(0o755)
    except OSError as e:
        log.error("Cannot write the generated cleanup script: %s", e)
        return ExitCode.INTERNAL_ERROR
    log.info("Generated cleanup script %s", path)

    if args.dry_run:
        log.info("Dry run: not connecting to the device")
        return ExitCode.SUCCESS

    return run_on_device(config, script, REMOTE_CLEANUP_SCRIPT_PATH, CLEANUP_RUN, path.with_suffix(".log"))


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    setup_logging(args.verbose)

    try:
        config = load_config(args.config)
        if args.cleanup:
            # The test cases play no part in the cleanup
            return cleanup(args, config)
        source_dir = config.testcases_dir
        if args.tests is not None:
            testcases = select_testcases(args.tests, source_dir, config)
        else:
            testcases = load_testcases(source_dir, config)
    except ConfigError as e:
        log.error("Configuration error: %s", e)
        return ExitCode.CONFIG_ERROR

    script = generate_script(config, stop_on_failure=args.stop_on_failure, prevent_cleanup=args.prevent_cleanup)
    try:
        testcase_lib = TESTCASE_LIB_PATH.read_text()
    except OSError as e:
        log.error("Cannot read the test case functions %s: %s", TESTCASE_LIB_PATH, e)
        return ExitCode.INTERNAL_ERROR
    testcase_scripts = {testcase_filename(tc): generate_testcase_script(tc, config) for tc in testcases}
    testcase_dir = args.output.parent / "testcases"
    try:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(script)
        args.output.chmod(0o755)
        testcase_dir.mkdir(exist_ok=True)
        for old in testcase_dir.glob("*.sh"):
            old.unlink()
        (testcase_dir / TESTCASE_LIB_NAME).write_text(testcase_lib)
        for filename, content in testcase_scripts.items():
            (testcase_dir / filename).write_text(content)
            (testcase_dir / filename).chmod(0o755)
    except OSError as e:
        log.error("Cannot write generated scripts: %s", e)
        return ExitCode.INTERNAL_ERROR
    log.info("Generated test suite script %s and %d test case script(s) in %s",
             args.output, len(testcase_scripts), testcase_dir)

    if args.dry_run:
        log.info("Dry run: not connecting to the device")
        return ExitCode.SUCCESS

    if args.prevent_cleanup:
        log.warning("--prevent-cleanup: the device will be left as the run leaves it; "
                    "clean up afterwards with --cleanup and the same configuration")
    return run_on_device(config, script, REMOTE_SCRIPT_PATH, TESTSUITE_RUN, args.output.with_suffix(".log"),
                         testcase_lib, testcase_scripts)


if __name__ == "__main__":
    sys.exit(main())
