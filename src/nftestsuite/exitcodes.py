"""Exit codes shared by the generated shell script and the Python runner.

The generated script exits with one of the "script" codes below so the runner
can tell which step failed.  Codes >= 100 are only ever produced by the Python
runner itself (they cannot collide with shell-reserved codes like 2, 126, 127
or 128+signal).
"""

from enum import IntEnum


class ExitCode(IntEnum):
    SUCCESS = 0
    INTERNAL_ERROR = 1
    ALREADY_RUNNING = 9
    BEFORE_NETWORK_SETUP = 10
    NETWORK_SETUP = 20
    NETWORK_CONFLICT = 21
    SETUP_FIREWALL = 30
    BEFORE_TEST_SUITE = 40
    TEST_SUITE = 50
    TEST_CASE_ERROR = 51
    AFTER_TEST_SUITE = 60
    CLEANUP_FIREWALL = 70
    NETWORK_CLEANUP = 80
    AFTER_NETWORK_CLEANUP = 90
    INTERRUPTED = 99
    # Python runner only
    CONFIG_ERROR = 100
    CONNECTION_ERROR = 101
    UPLOAD_ERROR = 102


DESCRIPTIONS = {
    ExitCode.SUCCESS: "success",
    ExitCode.INTERNAL_ERROR: "internal error",
    ExitCode.ALREADY_RUNNING: "another test suite run or cleanup is already in progress on the device",
    ExitCode.BEFORE_NETWORK_SETUP: "beforeNetworkSetup hook failed",
    ExitCode.NETWORK_SETUP: "network namespace setup failed",
    ExitCode.NETWORK_CONFLICT: "a network namespace or interface name is already in use on the device",
    ExitCode.SETUP_FIREWALL: "setupFirewall hook failed",
    ExitCode.BEFORE_TEST_SUITE: "beforeTestSuite hook failed",
    ExitCode.TEST_SUITE: "test suite failed: one or more tests failed",
    ExitCode.TEST_CASE_ERROR: "test suite failed: a test case stopped early with an error, so some tests were not run",
    ExitCode.AFTER_TEST_SUITE: "afterTestSuite hook failed",
    ExitCode.CLEANUP_FIREWALL: "cleanupFirewall hook failed",
    ExitCode.NETWORK_CLEANUP: "network namespace cleanup failed",
    ExitCode.AFTER_NETWORK_CLEANUP: "afterNetworkCleanup hook failed",
    ExitCode.INTERRUPTED: "interrupted by a signal",
    ExitCode.CONFIG_ERROR: "configuration error",
    ExitCode.CONNECTION_ERROR: "SSH connection error",
    ExitCode.UPLOAD_ERROR: "failed to copy files to the device",
}

# Codes the generated script itself can exit with.
SCRIPT_CODES = [code for code in ExitCode if code < 100]


def describe(code: int) -> str:
    try:
        return DESCRIPTIONS[ExitCode(code)]
    except ValueError:
        return "unexpected exit code (possibly a shell error in the generated script)"
