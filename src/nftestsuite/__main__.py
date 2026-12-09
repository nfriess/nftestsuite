"""Command line entry point: python -m nftestsuite"""

from __future__ import annotations

import argparse
import logging
import re
import shlex
import sys
from pathlib import Path
from typing import TextIO

from .config import ConfigError, TestSuiteConfig, load_config, load_testcases
from .exitcodes import ExitCode, describe
from .remote import Device, RemoteError
from .scriptgen import REMOTE_PIDFILE, REMOTE_SCRIPT_PATH, generate_script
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

log = logging.getLogger("nftestsuite")
device_log = logging.getLogger("nftestsuite.device")


def setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format=LOG_FORMAT,
        datefmt=LOG_DATEFMT,
        stream=sys.stderr,
    )
    # paramiko is very chatty at DEBUG level
    logging.getLogger("paramiko").setLevel(logging.WARNING)


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="nftestsuite", description="Run a netfilter test suite on an OpenWRT device.")
    parser.add_argument("-c", "--config", type=Path, default=Path("conf/testsuite.yaml"),
                        help="test suite configuration (default: %(default)s)")
    parser.add_argument("-t", "--testcases", type=Path,
                        help="test case directory (default: 'testcases' next to the config file)")
    parser.add_argument("-o", "--output", type=Path, default=Path("build/testsuite.sh"),
                        help="where to write the generated script locally (default: %(default)s); "
                             "the device output is saved alongside it with a .log suffix, and the test case "
                             "scripts in a 'testcases' directory next to it")
    parser.add_argument("-x", "--stop-on-failure", action="store_true",
                        help="stop at the first failed test (probe) instead of running every test case")
    parser.add_argument("-n", "--dry-run", action="store_true",
                        help="only generate the script, do not connect to the device")
    parser.add_argument("-v", "--verbose", action="store_true", help="enable debug logging")
    return parser.parse_args(argv)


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
    config: TestSuiteConfig, script: str, testcase_lib: str, testcase_scripts: dict[str, str], log_path: Path
) -> int:
    try:
        device = Device(config.host, config.port, config.username, config.password)
        device.connect()
    except RemoteError as e:
        log.error("%s", e)
        return ExitCode.CONNECTION_ERROR

    with device:
        # Refuse before touching the device if a run is already in progress
        # (wiping its test case directory would break it).
        pidfile = shlex.quote(REMOTE_PIDFILE)
        try:
            status, _ = device.run(f'[ -f {pidfile} ] && kill -0 "$(cat {pidfile})" 2>/dev/null')
        except RemoteError as e:
            log.error("%s", e)
            return ExitCode.CONNECTION_ERROR
        if status == 0:
            log.error("Another test suite run is already in progress on %s", config.host)
            return ExitCode.ALREADY_RUNNING

        try:
            for f in config.files:
                log.info("Copying %s to %s:%s", f.source, config.host, f.destination)
                device.upload_file(f.source, f.destination)
            tcdir = shlex.quote(REMOTE_TESTCASE_DIR)
            log.info("Recreating %s:%s", config.host, REMOTE_TESTCASE_DIR)
            status, output = device.run(f"rm -rf {tcdir} && mkdir -p {tcdir}")
            if status != 0:
                raise RemoteError(f"failed to recreate {REMOTE_TESTCASE_DIR} (exit status {status}): {output.strip()}")
            dest = f"{REMOTE_TESTCASE_DIR}/{TESTCASE_LIB_NAME}"
            log.info("Copying test case functions to %s:%s", config.host, dest)
            device.upload(testcase_lib.encode(), dest, 0o644)
            for filename, content in testcase_scripts.items():
                dest = f"{REMOTE_TESTCASE_DIR}/{filename}"
                log.info("Copying test case %s to %s:%s", filename, config.host, dest)
                device.upload(content.encode(), dest, 0o755)
            log.info("Copying generated script to %s:%s", config.host, REMOTE_SCRIPT_PATH)
            device.upload(script.encode(), REMOTE_SCRIPT_PATH, 0o755)
        except RemoteError as e:
            log.error("%s", e)
            return ExitCode.UPLOAD_ERROR

        log.info("Starting %s on %s (device output saved to %s)", REMOTE_SCRIPT_PATH, config.host, log_path)
        try:
            device.start_script(REMOTE_SCRIPT_PATH)
            with log_path.open("w") as raw_log:
                status = device.follow_script(lambda line: relay_device_line(line, raw_log))
        except RemoteError as e:
            log.error("%s", e)
            return ExitCode.CONNECTION_ERROR

    if status == ExitCode.SUCCESS:
        log.info("Test suite run succeeded")
    else:
        log.error("Test suite run failed with exit code %d: %s", status, describe(status))
    return status


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    setup_logging(args.verbose)

    try:
        config = load_config(args.config)
        testcases = load_testcases(args.testcases or config.path.parent / "testcases", config)
    except ConfigError as e:
        log.error("Configuration error: %s", e)
        return ExitCode.CONFIG_ERROR

    script = generate_script(config, stop_on_failure=args.stop_on_failure)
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

    return run_on_device(config, script, testcase_lib, testcase_scripts, args.output.with_suffix(".log"))


if __name__ == "__main__":
    sys.exit(main())
