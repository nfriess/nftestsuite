# nftestsuite

A tool for testing Linux netfilter (firewall) scripts on an OpenWRT device.

nftestsuite builds a small virtual test network on the device itself: each
configured network (e.g. `lan`, `wan`) becomes a Linux network namespace
connected to the device by a veth pair. Test cases then start listeners in
some networks and send probes from others through the device's firewall,
checking that each connection is accepted, rejected or dropped as expected.
No real cabling or extra machines are needed.

## How it works

The program runs on your workstation and does the following:

1. Reads `conf/testsuite.yaml` and the test case files in `conf/testcases/`.
2. Generates a shell script (`build/testsuite.sh`) that runs the whole test
   suite on the device, plus one script per test case (`build/testcases/`).
   A test case script only lists its listeners and probes as calls to the
   shared functions in `src/testcase-functions.sh`, which it sources. The
   scripts are written for busybox `ash`, the shell OpenWRT uses.
3. Connects to the device over SSH and copies the files listed under `files:`,
   the test case scripts and `testcase-functions.sh` (to `/tmp/testcases/`,
   which is emptied first so no stale test cases from earlier runs are picked
   up) and the main script (to `/tmp/nftestsuite.sh`).
4. Starts the script on the device, shows its output in your terminal as it
   runs, and saves the raw output to `build/testsuite.log`.

### Surviving network interruptions

Loading a firewall can briefly cut the device's network, which can drop the
SSH connection. So the script is not tied to the connection: it runs detached
on the device (in its own session, unaffected by a hang-up), writing its
output to `/tmp/nftestsuite.log` there, and its exit status to
`/tmp/nftestsuite.status` when it ends. The runner follows that log over
short SSH commands, each with a timeout. If the connection is lost it logs a
warning, keeps trying to reconnect for up to 5 minutes, and resumes the output
exactly where it left off. If it cannot reconnect, the test suite still runs
to completion (including cleanup) on the device, and its output and exit
status can be read from those two files.

This only helps if the firewall under test still allows SSH from your machine
to the device once it is up.

The generated script performs these steps in order:

| Step | Action                                                     |
|------|------------------------------------------------------------|
| 1    | `beforeNetworkSetup` hooks                                 |
| 2    | Create the network namespaces and veth pairs               |
| 3    | `setupFirewall` hooks: install the firewall under test     |
| 4    | `beforeTestSuite` hooks                                    |
| 5    | Run the test cases                                         |
| 6    | `afterTestSuite` hooks                                     |
| 7    | `cleanupFirewall` hooks                                    |
| 8    | Remove the network namespaces and veth pairs               |
| 9    | `afterNetworkCleanup` hooks                                |

Hooks are shell commands run on the device. Each runs in its own subshell.

### Failure handling

If a step fails, the script stops at that step and then *unwinds*: it runs
the cleanup counterpart of every step that had started (including the one that
failed), in reverse order. For example, if a `setupFirewall` hook fails,
`cleanupFirewall`, network cleanup and `afterNetworkCleanup` still run, but
`afterTestSuite` does not.

- Setup hooks (steps 1, 3 and 4) stop at the first failing command.
- Cleanup hooks (steps 6, 7 and 9) run every command, even if one fails, and
  report failure afterwards.
- If `preventCleanup: true` is set, **all** cleanup is skipped, whether the
  run succeeded or failed. The device is left as it was for inspection.

### Safety: existing namespaces and interfaces

Before creating anything, the script checks that none of the configured
namespace or interface names already exist on the device. If any do, it
**aborts without touching them** (exit code 21). This protects interfaces
the device depends on, such as its management interface, from a typo in the
configuration. Cleanup only ever removes namespaces and interfaces created by
the current run.

This also means leftovers from a run with `preventCleanup: true` must be
removed by hand before the next run. The error message tells you the command
to use, e.g. `ip netns del lan` or `ip link del testlan`.

## Test cases

Each file in `conf/testcases/` (`*.yaml`) is one test case; see
`conf/testcases/test1.yaml` for a commented example. A test case has:

- **`listeners`**: netcat listeners to start, each in a network's namespace,
  for a protocol (`tcp` or `udp`) and port, optionally bound to one `host`
  address of that network.
- **`probe`**: connection attempts to make, in order. Each is sent from a
  network's namespace to a destination address, protocol and port, with the
  expected outcome. An optional `source` picks which of the network's
  addresses the probe is sent from (by default the kernel picks one, usually
  the first), for testing rules that match on a source host:

  | `expect`  | Passes when                                                       |
  |-----------|-------------------------------------------------------------------|
  | `accept`  | the probe reached one of the test case's listeners                |
  | `reject`  | the connection was refused (TCP reset or ICMP unreachable)        |
  | `timeout` | there was no answer within `probeTimeout` seconds (e.g. DROP)     |

Every probe sends a unique token, and `accept` only passes if that token is
received by one of the test case's own listeners. A TCP connection answered by
something else (for instance a service on the router itself) is reported as
`accept-elsewhere` and never passes.

Test cases run in alphabetical order of their file names, so prefix them with
numbers (`10-lan-to-wan.yaml`, `20-port-forwards.yaml`, …) to control the order.
The name `testcase-functions` is reserved for the shared functions file.
Each probe counts as one **test**. By default every test in every test case is
run, even after failures: each failure is reported as it happens, and the run
ends with a summary that counts the tests and lists the failed ones:

```
[ ERROR ] ==== Test results: 5 passed, 2 failed, 2 not run (of 9 tests in 4 test cases) ====
[ ERROR ] Failed tests:
[ ERROR ]   20-fails: probe 2: lan -> 1.2.3.5 tcp/2222: expected accept, got timeout
[ ERROR ]   20-fails: probe 3: lan -> 1.2.3.5 tcp/4444: expected timeout, got reject
[ ERROR ] Test cases that stopped early because of an error:
[ ERROR ]   30-error: not all listeners could be started, so no probes were run
```

Tests are "not run" when their test case stopped early because of an error (for
example a listener that could not start); the other test cases still run. With
`--stop-on-failure` (`-x`) the run instead stops at the first failed test or
test case error, and the remaining tests are counted as not run.

Listeners are stopped at the end of every test case, whether it passed, failed
or was interrupted.

### netcat

Listeners and probes use netcat (`nc` by default, set `netcat:` in
`testsuite.yaml` to change it). OpenWRT's busybox `nc` lacks UDP and reliable
listen support, so install a full netcat, e.g. with a `beforeNetworkSetup` hook
(`apk add netcat`). The scripts use only the common options (`-l -p`, `-s`,
`-u`, `-w`, `-v`, `-n`) and identify a refused or unreachable connection from
netcat's error message, so other netcat variants should work too. `-n` is
always used so netcat never tries DNS: inside a test network namespace the
device's DNS resolver is unreachable, and each lookup would stall for seconds.

The scripts don't rely on netcat to decide when a probe is over, since variants
disagree (some keep an idle connection open forever after their input ends).
Instead, a probe ends as soon as its token reaches a listener, netcat exits by
itself, or `probeTimeout` plus half a second has passed, and any netcat still
running is then stopped.

**UDP caveat:** UDP has no connection, so `accept` and `timeout` are reliable,
but `reject` (ICMP port unreachable) is only detected if your netcat prints an
error for it. OpenBSD netcat, for example, exits silently, so a rejected UDP
probe would be reported as `timeout`.

## Requirements

On your workstation:

- Python 3.11 or newer
- [PyYAML](https://pypi.org/project/PyYAML/) and
  [paramiko](https://pypi.org/project/paramiko/)

On the device (OpenWRT):

- SSH access as `root` (or another user able to manage network namespaces),
  either with an SSH key or a password
- An `ip` command with network namespace support (`ip netns`), the
  `kmod-veth` kernel module and a full netcat (see above). These can be
  installed by a `beforeNetworkSetup` hook, as in the example configuration.

SFTP is **not** needed: files are copied over a plain SSH session, which works
with OpenWRT's default dropbear SSH server.

## Installation

```sh
pip install -e .
```

This installs the `nftestsuite` command. To run it without installing:

```sh
pip install -r requirements.txt
PYTHONPATH=src python3 -m nftestsuite
```

## Configuration

- `conf/testsuite.yaml` — the device to test, the networks to simulate, files
  to copy and the hooks to run. The example file is commented and is the
  reference for the available settings.
- `conf/testcases/*.yaml` — one file per test case (see [Test cases](#test-cases)).

For SSH key authentication, leave `password:` unset. Your SSH agent and the
default keys in `~/.ssh/` are used. Host keys are checked against
`~/.ssh/known_hosts`. An unknown host only produces a warning, but a host
whose key has *changed* is refused.

## Usage

```sh
nftestsuite [-c CONFIG] [-t TESTCASES] [-o OUTPUT] [-x] [-n] [-v]
```

| Option              | Description                                                                 |
|---------------------|-----------------------------------------------------------------------------|
| `-c`, `--config`    | Test suite configuration (default `conf/testsuite.yaml`)                    |
| `-t`, `--testcases` | Test case directory (default: `testcases/` next to the config file)         |
| `-o`, `--output`    | Where to write the generated script (default `build/testsuite.sh`). The test case scripts go in `testcases/` next to it, and the device output is saved next to it with a `.log` suffix. |
| `-x`, `--stop-on-failure` | Stop at the first failed test (probe) instead of running all the tests |
| `-n`, `--dry-run`   | Only generate the script; do not connect to the device                      |
| `-v`, `--verbose`   | Show debug messages, including every command the script runs                |

Relative local paths under `files:` are looked up from the current directory
first, then from the configuration file's directory.

Examples:

```sh
# Generate the scripts and inspect them without touching the device
nftestsuite --dry-run
less build/testsuite.sh build/testcases/*.sh

# Run the test suite with full detail
nftestsuite -v
```

### Output

All messages, both from the program and from the script on the device, use
the format:

```
[2026-11-23 20:25:06] [ INFO ] ==== Step 2/9: Network namespace setup ====
```

Messages from a test case are prefixed with its name, and each probe is
reported as `PASS` or `FAIL` with the expected and actual outcome:

```
[2026-11-25 20:28:26] [ INFO ] [10-basic] PASS probe 1: lan -> 1.2.3.5 tcp/22: expected accept, got accept
[2026-11-25 20:28:27] [ ERROR ] [30-fails] FAIL probe 1: lan -> 1.2.3.5 tcp/2222: expected accept, got timeout
```

Output printed by hook commands is passed through as `INFO` messages.

### Interrupting a run

Pressing **Ctrl-C** once asks the script on the device to stop and clean up.
Its output keeps coming while it unwinds. The script reacts once the command
it is currently running has finished. Pressing Ctrl-C a second time stops the
runner from waiting; the script itself carries on (and cleans up) on the
device, with its output in `/tmp/nftestsuite.log`.

Only one test suite can run on a device at a time. This is enforced with the
lock file `/tmp/nftestsuite.pid` on the device.

## Exit codes

`nftestsuite` exits with the generated script's exit code, so scripts and CI
jobs can tell where a run failed. When more than one step fails, the first
failure determines the code.

| Code | Meaning                                                           |
|------|-------------------------------------------------------------------|
| 0    | Success                                                           |
| 1    | Internal error                                                    |
| 9    | Another test suite run is already in progress on the device       |
| 10   | `beforeNetworkSetup` hook failed                                  |
| 20   | Network namespace setup failed                                    |
| 21   | A namespace or interface name is already in use on the device     |
| 30   | `setupFirewall` hook failed                                       |
| 40   | `beforeTestSuite` hook failed                                     |
| 50   | Test suite failed: one or more tests (probes) did not behave as expected |
| 51   | Test suite failed: a test case stopped early with an error (e.g. a listener failed to start), so some tests were not run. Takes precedence over 50 |
| 60   | `afterTestSuite` hook failed                                      |
| 70   | `cleanupFirewall` hook failed                                     |
| 80   | Network namespace cleanup failed                                  |
| 90   | `afterNetworkCleanup` hook failed                                 |
| 99   | Interrupted by a signal                                           |
| 100  | Configuration error *(detected locally, nothing was run)*         |
| 101  | SSH connection error                                              |
| 102  | Failed to copy files to the device                                |

The generated script can also be run by hand on the device
(`sh /tmp/nftestsuite.sh`). It uses the same exit codes, and its header
lists them. So can a single test case (`sh /tmp/testcases/test1.sh`) once the
networks are set up: it exits with 0 (passed), 1 (failed: a probe did not
behave as expected) or 2 (failed with an error before all probes ran).

## Project layout

```
conf/testsuite.yaml        example test suite configuration
conf/testcases/            test case files
files/                     example files copied to the device
build/                     generated scripts and device output (created on each run)
src/testcase-functions.sh  shell functions shared by every test case script
src/nftestsuite/
  __main__.py              command line interface and logging
  config.py                configuration loading and validation
  scriptgen.py             generation of the main device-side shell script
  testgen.py               generation of the test case scripts
  remote.py                SSH connection, file upload and script execution
  exitcodes.py             exit codes shared by the program and the script
```
