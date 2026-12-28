# nftestsuite

A tool for testing Linux netfilter (firewall) scripts on Linux hosts,
including Ubuntu and OpenWRT, but it should work on any Linux system
that supports network namespaces.

nftestsuite builds a small virtual test network on the device itself: each
configured network (e.g. `lan`, `wan`) becomes a Linux network namespace
connected to the device by a veth pair. Test cases then start listeners in
some networks and send probes from others through the device's firewall,
checking that each connection is accepted, rejected or dropped as expected.
No real cabling or extra machines are needed.

## How it works

The program runs on your workstation and does the following:

1. Reads `conf/testsuite.yaml` and the test case files in its test case
   directory (`conf/testcases/`, see [Test cases](#test-cases)).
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
- With `--prevent-cleanup`, **all** cleanup is skipped, whether the run
  succeeded or failed. The device is left as it was for inspection; see
  [Keeping the device's state](#keeping-the-devices-state-for-debugging).

### Safety: existing namespaces and interfaces

Before creating anything, the script checks that none of the configured
namespace or interface names already exist on the device. If any do, it
**aborts without touching them** (exit code 21). This protects interfaces
the device depends on, such as its management interface, from a typo in the
configuration. Cleanup only ever removes namespaces and interfaces created by
the current run.

This also means leftovers from a run with `--prevent-cleanup` must be
removed before the next run: run `nftestsuite --cleanup` (see below), or
remove them by hand with the command the error message gives, e.g.
`ip netns del lan` or `ip link del testlan`.

### Keeping the device's state for debugging

`--prevent-cleanup` skips the whole cleanup at the end of a run (steps 6 to
9): the `afterTestSuite` and `cleanupFirewall` hooks don't run, and the
network namespaces and veths stay, so you can log in to the device and look
around, e.g. `ip netns exec lan ping 1.2.3.5`. Each test case still stops
its own listeners when it ends.

`nftestsuite --cleanup`, with the same configuration, then does that cleanup.
It runs no tests and uploads no test cases (the `files:` are uploaded again,
in case the hooks need them and the device was rebooted). Its script,
`/tmp/nftestsuite-cleanup.sh` on the device, has no record of what the earlier
run created, so it removes whatever of the configuration is there:

1. Test case leftovers: processes whose command line names a test case work
   directory (`/tmp/nftestsuite-tc.*`), such as listeners of a test case that
   was killed, and those work directories, results files and hook FIFOs.
2. The `afterTestSuite` hooks.
3. The `cleanupFirewall` hooks.
4. For each network, its device-side veth (which removes the namespace end
   too) and its namespace, if present. A configured interface that exists but
   is **not a veth** is left alone and reported as an error (exit code 80):
   nftestsuite only ever creates veths, so it is not one of its own, and a
   wrong name in the configuration must not take out an interface the device
   needs.
5. The `afterNetworkCleanup` hooks.

Every step runs, whether or not the earlier run got that far, so cleanup
hooks should cope with having nothing to clean up (e.g. a daemon that is not
running). Running `--cleanup` when nothing is left over is harmless. It
exits with the same codes as the cleanup steps of a test suite run (60, 70,
80, 90), or 0. It cannot be interrupted half way; Ctrl-C only stops the
runner from waiting for it. Its output is saved to `build/cleanup.log`, and
on the device it is in `/tmp/nftestsuite-cleanup.log`.

## Test cases

Each file in the test case directory (`*.yaml` or `*.yml`) is one test case.
The directory is set by `testcases:` in `testsuite.yaml`:

```yaml
testsuite:
  testcases: testcases        # the default: conf/testcases, next to testsuite.yaml
```

A relative path (`testcases`, `./foo`, `../../foo`) is relative to the
directory of `testsuite.yaml`, not to the current directory, so the same
configuration works wherever you run `nftestsuite` from. An absolute path (or
`~/...`) is used as it is. A test case directory that does not exist is an
error. To run only some test cases, or test case files from elsewhere, use
[`--tests`](#running-only-some-test-cases).

The example configuration has six test cases, all commented:

- `10-basicwan.yaml`: TCP from `lan` to `wan`, accepted (with masquerading
  checked by `expectSource`), rejected and dropped, over IPv4 and IPv6;
- `15-nmapwan.yaml`: the same rules checked with nmap port scans of the `wan`
  host (see [Scans (nmap)](#scans-nmap));
- `16-nmapwan6.yaml`: all 65,535 TCP ports over IPv6, from `wan` to the
  router and a `lan` host and from `lan` to `wan`, scanned with `minRate`;
- `20-multicast.yaml`: multicast from `wan` into `lan` (see [Multicast](#multicast));
- `30-icmp.yaml`: pings accepted, dropped and rejected (see [ICMP](#icmp-ping));
- `40-broadcast.yaml`: UDP broadcasts between the router and `lan` (see
  [Broadcast](#broadcast)).

A test case has:

- **`listeners`**: ncat listeners to start, each in a network's namespace,
  for a protocol (`tcp` or `udp`) and port, optionally bound to one `host`
  address of that network.
- **`probe`**: connection attempts (or pings, see [ICMP](#icmp-ping)) to
  make, in order. Each is sent from a network's namespace to a destination
  address, protocol and port, with the expected outcome. An optional `source`
  picks which of the network's addresses the probe is sent from (by default
  the kernel picks one, usually the first), for testing rules that match on a
  source host:

  | `expect`  | Passes when                                                       |
  |-----------|-------------------------------------------------------------------|
  | `accept`  | the probe reached one of the test case's listeners (for `icmp`: an echo reply came back) |
  | `reject`  | the connection was refused (TCP reset or an ICMP error such as port unreachable or admin prohibited; for `udp` too) |
  | `timeout` | there was no answer within `probeTimeout` seconds (e.g. DROP)     |

- **`scan`**: nmap port scans, run after the probes (see
  [Scans (nmap)](#scans-nmap)). A test case needs probes, scans or both.

Every probe sends a unique token, and `accept` only passes if that token is
received by one of the test case's own listeners. A TCP connection answered by
something else (for instance a service on the router itself) is reported as
`accept-elsewhere` and never passes.

Probe keys:

| Key            | Required | Meaning                                                                  |
|----------------|----------|--------------------------------------------------------------------------|
| `network`      | yes      | network to send from: a configured network, or `main` (see below)       |
| `destination`  | yes      | IPv4 or IPv6 address to send to                                          |
| `protocol`     | yes      | `tcp`, `udp` or `icmp` (a ping, see [ICMP](#icmp-ping))                  |
| `port`         | yes      | destination port (not for `icmp`)                                        |
| `expect`       | yes      | `accept`, `reject` or `timeout`                                          |
| `source`       | no       | one of the network's addresses to send from (same family as `destination`) |
| `expectSource` | no       | address the probe must arrive from, for `accept` probes (SNAT checks)    |
| `type`         | no       | `unicast` (default), `broadcast` or `multicast`                          |
| `ttl`          | no       | multicast only: TTL to send with (default 8)                             |

Listener keys: `network` (a configured network or `main`), `protocol`, `port`,
and optionally `host` (an address to bind to) and `multicastGroup` (a group to
join, see [Multicast](#multicast)). A listener without a `host` listens on
IPv4, IPv6 or both, as the test case's probes and scans need (see [IPv6](#ipv6)).

### Checking the source address (SNAT and masquerading)

Set `expectSource:` on a probe to check the source address that the probe
arrives from, i.e. what SNAT or MASQUERADE turned it into:

```yaml
probe:
  - network: lan
    destination: 1.2.3.5
    protocol: tcp
    port: 80
    expect: accept
    expectSource: 1.2.3.4     # masqueraded to the router's wan address
```

The check is only made when the probe is accepted. A probe that arrives from
another address fails with, e.g.,
`expected accept from 1.2.3.4, got accept from 10.10.1.50`. On `reject` and
`timeout` probes `expectSource` is ignored, which is noted in the verbose (`-v`)
output, so the same probe list can keep `expectSource` on every entry.

The sender's address comes from ncat itself: for every connection (or UDP
sender) a listener's ncat runs a small recorder that stores the address ncat
gives it (`NCAT_REMOTE_ADDR`) next to the token it received, so each probe is
matched to exactly the connection that carried it. If ncat gives no address,
the probe fails with `got accept from an unknown address` and shows what the
listener's ncat printed.

### ICMP (ping)

A probe with `protocol: icmp` sends one ICMP echo request (a ping) instead of
a connection. It has no `port` and needs no listener, because the
destination's kernel answers it. IPv4 and IPv6 destinations both work.

```yaml
probe:
  - network: lan
    destination: 1.2.3.5
    protocol: icmp
    expect: accept
    expectSource: 1.2.3.4       # masqueraded to the router's wan address
  - network: wan
    destination: 10.10.1.50
    protocol: icmp
    expect: timeout             # dropped
  - network: wan
    destination: 1.2.3.4
    protocol: icmp
    expect: reject              # REJECTed by the router itself
```

| `expect`  | Passes when                                                          |
|-----------|----------------------------------------------------------------------|
| `accept`  | an echo reply came back                                              |
| `reject`  | an ICMP "destination unreachable" came back (e.g. an iptables `REJECT`, with any `--reject-with`) |
| `timeout` | nothing came back within `probeTimeout` seconds (e.g. `DROP`)        |

`conf/testcases/30-icmp.yaml` is a complete example, and `files/firewall.sh`
has the rules it tests.

How it works:

- **Sending.** The test case runs `ping -n -c 1 -W <probeTimeout>` (plus `-6`
  for IPv6 and `-I <source>` for a `source`), which busybox ping and iputils
  ping both understand. As with ncat, the script decides when the probe is
  over. Set `ping:` in `testsuite.yaml` to use another ping command.
- **Telling a reject from a timeout.** Busybox ping (OpenWRT's) prints nothing
  when an ICMP error comes back, exactly as when nothing comes back. Instead,
  the test case reads the kernel's count of ICMP "destination unreachable"
  messages received in the sender's namespace (`/proc/net/snmp` or
  `/proc/net/snmp6`) before and during the probe. If the count goes up, the
  probe was rejected. The count is per network namespace. For a test network
  only the probe's own traffic arrives there, so this is reliable. For pings
  from `main`, any unrelated ICMP error the device receives during the probe
  would also count as a reject.
- **`expectSource`.** A ping has no listener to report where it came from, so
  the source is checked where the echo request arrives. For an `accept` probe
  with `expectSource`, the destination must be an address of a test network.
  For the length of the probe, the test case adds an nftables table with a set
  to that network's namespace (never to the device's firewall). The set
  records the source of every echo request to the destination. This needs
  `nft` on the device. If an echo reply comes back but no request arrived
  there (something else on the way answered it), the probe fails with
  `got accept from an unknown address`. As for `tcp` and `udp`, `expectSource`
  is ignored on `reject` and `timeout` probes.
- Pings from `main` need the device's firewall to let the echo replies back
  in (its `INPUT` chain), as for any other traffic from the router itself.

`icmp` probes must be unicast: `broadcast`, `multicast` and `ttl` are refused,
as is a `port`.

### Scans (nmap)

A `scan:` section checks many ports at once with an nmap port scan, rather
than one probe per port. Besides confirming that the allowed ports get
through, a scan shows ports that are reachable but should not be. From
`conf/testcases/15-nmapwan.yaml` (with the same listeners as
`10-basicwan.yaml`):

```yaml
scan:
  - network: lan
    targets: 1.2.3.5
    expect:
      accept: [22, 80, 443]
      reject: [1234]
      default: timeout
  - network: lan
    source: fd00:10:1::51
    targets: [2001:db8:1:2::5]
    ports: 1-1024
    expect:
      accept: [22, 80, 443]
      reject: [25, 1234]
      default: timeout
```

| Key        | Required | Meaning                                                                 |
|------------|----------|-------------------------------------------------------------------------|
| `network`  | yes      | network to scan from: a configured network, or `main`                  |
| `targets`  | yes      | one address or a list, IPv4 and/or IPv6                                 |
| `ports`    | no       | ports to scan, as for nmap's `-p`: `1-1024` (the default), `22,80,8000-8100`, or a list. Every port listed under `expect` is scanned as well. |
| `expect`   | no       | lists of ports (or ranges) under `accept`, `reject` and `timeout`, and `default`: the outcome of every other scanned port (default `timeout`) |
| `source`   | no       | one of the network's addresses to scan from (all targets must be of its family) |
| `protocol` | no       | `tcp`, the default and the only choice (see below)                      |
| `minRate`  | no       | send at least this many packets per second (nmap's `--min-rate`), a whole number; for large scans of targets that drop most ports (see **Run time** below). Default: nmap's own pacing |

Each port's result is put in the same words as a probe's:

| Outcome   | nmap's state (reason)                                              |
|-----------|---------------------------------------------------------------------|
| `accept`  | open (syn-ack): a listener answered                                 |
| `reject`  | closed (reset): nothing listens there, or a `REJECT --reject-with tcp-reset`; or filtered with an ICMP error (e.g. port-unreach, admin-prohibited): a `REJECT` |
| `timeout` | filtered (no-response): e.g. a `DROP`                               |

Each target is one test. It passes if every scanned port has its expected
outcome; otherwise the failure lists exactly which ports differed:

```
FAIL scan 1: lan -> 1.2.3.5 tcp/1-1024,1234,8080: expected accept, got timeout (filtered, no-response): 8080; expected timeout, got accept (open, syn-ack): 443
```

A passing scan sums up what it saw:

```
PASS scan 1: lan -> 1.2.3.5 tcp/1-1024,1234: every port as expected (accept: 22,80,443; reject: 1234; timeout: 1021 other port(s))
```

Targets that should give different results need separate scans, as IPv4
and IPv6 do above (only `ip6tables` rejects tcp/25).

How it works and what to keep in mind:

- **The scan.** Each target gets its own `nmap -n -Pn -sS -T4 --max-retries 1
  --reason --host-timeout <t>s [--min-rate <minRate>] -p <ports> -oX <file>
  [-6] [-S <source>] <target>`, in the network's namespace. `-sS` is a SYN
  scan: nmap resets an open port before the connection is made, so the test
  case's listeners never see a connection. `-Pn` skips host discovery (a
  firewall may drop pings). The XML lists each port's state and reason; ports
  in the most common state are given as ranges, so every scanned port is
  checked.
- **Listeners.** A port is only `accept` if something listens on it, so a
  scan needs the same listeners as the equivalent probes.
- **`reject` vs closed.** A TCP reset looks the same whether the target has
  nothing listening or the firewall sent it (`REJECT --reject-with
  tcp-reset`). In the example, tcp/1234 is forwarded but nothing listens on
  it, so it is `reject` just like IPv6 tcp/25, which `ip6tables` rejects.
- **No `expectSource`.** nmap sees the reply, not where its SYN arrived, so a
  scan cannot check SNAT. Use probes for that.
- **TCP only.** nmap cannot tell an open UDP port from one whose datagrams are
  dropped (both are `open|filtered`) without a reply from a real service, and
  UDP scans are very slow.
- **Run time.** nmap gives up on a target after `60 + ports/100` seconds
  (`--host-timeout`), and the test case then stops with an error rather than
  report a partial scan. How long a scan takes depends on how many ports
  answer. On the OpenWRT test device, scanning the `wan` host from `lan`
  (a few ports answer, the rest are dropped) took 5 to 6 seconds for 1,025
  ports and about 90 seconds for all 65,535. A target that answers on no
  port at all, e.g. one behind a DROP policy, is far slower, as nmap has no
  replies to pace itself by: from `wan`, 1,024 ports of the router took 22
  seconds, and a `lan` host could not be scanned even for 1,024 ports
  within the host timeout.
- **`minRate`.** For such scans, set `minRate`: nmap then sends at least
  that many packets per second (`--min-rate`). Each port that does not
  answer is sent twice (`--max-retries 1`), so a scan of mostly dropped
  ports takes about `2 × ports / minRate` seconds: all 65,535 ports at 5,000
  take about 27 seconds, whether or not the target answers on any port.
  `conf/testcases/16-nmapwan6.yaml` scans every port this way. A rate the
  device or the network cannot keep up with loses packets, and a lost
  SYN-ACK or reset makes its port look like `timeout`: a scan that expects
  `accept` or `reject` ports then fails, and one that expects only
  `timeout` can miss a port that should not answer. Keep the rate moderate
  (1,000 to 5,000), and check it once with a scan that has open and closed
  ports, as the example does. Without `minRate`, nmap paces itself, and a
  small `minRate` (below the rate nmap would choose anyway) changes nothing.
- **nmap.** The `nmap` command can be changed with `nmap:` in
  `testsuite.yaml` (default `nmap`). A test case with scans checks for it
  first and stops with an error if it is missing. Tested with nmap 7.95.

### The device itself: `network: main`

`network: main` stands for the device's own network namespace (where its real
interfaces and services are) instead of a test network. Because of that, no
configured network may be called `main`.

- A **listener** in `main` checks traffic addressed to the router itself (the
  `INPUT` chain), e.g. a broadcast from a test network.
- A **probe** from `main` checks traffic sent by the router (the `OUTPUT`
  chain), e.g. a broadcast into a test network.

Listeners in `main` share the device's ports with its own services, so pick
ports that nothing on the device uses: if a service already listens on the
port, the listener's ncat cannot start and the test case stops with an error. A
`host` on a `main` listener or a `source` on a `main` probe can be any of the
device's addresses; they are not checked against the configuration.

When the device's firewall drops a probe sent from `main`, ncat fails with
"Operation not permitted". The scripts count this as `timeout`, the same as a
drop anywhere else.

### Broadcast

Broadcast probes send a UDP datagram to a broadcast address. A destination of
`255.255.255.255` is a broadcast automatically. For a subnet broadcast address
(e.g. `10.10.1.255`) set `type: broadcast`. From
`conf/testcases/40-broadcast.yaml` (the ports are arbitrary):

```yaml
listeners:
  - network: lan              # the test network
    protocol: udp
    port: 9997
  - network: main             # the router itself: accepted by the firewall
    protocol: udp
    port: 9999
  - network: main             # the router itself: rejected by the firewall
    protocol: udp
    port: 9998
probe:
  # The router broadcasts into lan, from its lan address: its OUTPUT chain
  # (policy ACCEPT in files/firewall.sh) lets it out
  - network: main
    type: broadcast
    destination: 10.10.1.255
    protocol: udp
    port: 9997
    expect: accept
    expectSource: 10.10.1.1
  # A host on lan broadcasts to everyone: the router's INPUT chain accepts
  # udp/9999 from testlan
  - network: lan
    destination: 255.255.255.255
    protocol: udp
    port: 9999
    expect: accept
  # ...and rejects udp/9998, which the sender sees as a timeout (see below)
  - network: lan
    destination: 255.255.255.255
    protocol: udp
    port: 9998
    expect: timeout
```

The matching rules in `files/firewall.sh`:

```sh
iptables -A INPUT -i testlan -p udp --dport 9999 -j ACCEPT
iptables -A INPUT -i testlan -p udp --dport 9998 -j REJECT --reject-with icmp-port-unreachable
```

The test case also sends `lan`'s subnet broadcast (`10.10.1.255`) from `lan`
to both router ports (with `source: 10.10.1.51` and
`expectSource: 10.10.1.51` on the accepted one), and from `wan` (a directed
broadcast: the router does not forward it, because Linux's `bc_forwarding` is
off by default, and its `FORWARD` chain would drop it anyway).

A broadcast datagram never leaves its subnet, so the listener must be in
`main` (for a broadcast from a test network) or in the test network (for a
broadcast from `main`). Listeners for broadcasts must not have a `host`,
because a socket bound to a unicast address does not receive broadcasts.

ncat allows broadcasts by itself (`SO_BROADCAST`), so no option is needed
(the old `netcatBroadcast:` setting is ignored, with a warning). A datagram to
`255.255.255.255` leaves by the route it matches, normally the network's
default route; a network without one (`defaultRoute: false`) needs a `source:`
on the probe. Otherwise ncat fails with "Network unreachable", and the test
case stops with an error that says so rather than counting it as a reject.

Broadcast and multicast probes must use `udp`, and only `accept` and `timeout`
can be expected, because nothing answers a broadcast or multicast datagram
with an error: the kernel never sends an ICMP error about one, so even a
`REJECT` rule looks like a `DROP` to the sender (a timeout).

### Multicast

Multicast probes check whether multicast traffic passes through the router
from one test network to another. A destination in `224.0.0.0/4` (or `ff00::/8`)
makes a probe `multicast`. The receiving test network needs a listener that
joins the group. From `conf/testcases/20-multicast.yaml`:

```yaml
listeners:
  - network: lan
    protocol: udp
    port: 5000
    multicastGroup: 239.1.2.3
probe:
  # Routed and allowed: arrives unchanged from the wan host (no NAT)
  - network: wan
    destination: 239.1.2.3
    protocol: udp
    port: 5000
    expect: accept
    expectSource: 1.2.3.5
```

How it works:

- **Joining the group.** ncat cannot join a multicast group, so the test
  case adds the group to the listener's interface inside its namespace (`eth0`
  unless the network sets `remote.ifname`) with
  `ip addr add 239.1.2.3/32 dev eth0 autojoin`, and removes it again at the
  end. This needs an `ip` that knows the `autojoin` flag (iproute2's `ip-full`
  or `ip-tiny`; busybox's `ip` does not have it). Multicast listeners must be
  in a test network, not `main`, and cannot have a `host`.
- **TTL.** ncat sends multicast with TTL 1 and has no option to change it,
  and no router forwards TTL 1. For
  each multicast probe, the test case therefore adds a rule in the *sender's
  test namespace* (never in the device's firewall) that sets the TTL of the
  probe's packets to `ttl:` (default 8). It uses nftables
  (`ip ttl set` / `ip6 hoplimit set`) if `nft` is installed. Otherwise it
  falls back to iptables' `TTL` / ip6tables' `HL` target (`kmod-ipt-ipopt`).
  For the same reason, multicast probes cannot be sent from `main`. To check
  that the router does not forward TTL-1 multicast, use `ttl: 1` with
  `expect: timeout`.
- **Multicast routing is up to you.** The Linux kernel only forwards multicast
  between interfaces that a multicast routing daemon has set up routes for. A
  firewall that allows the traffic is not enough. Install and configure one,
  e.g. `smcroute`, in hooks. Routes have to name the router's ends of the test
  networks (the `local.ifname` interfaces), which exist only after step 2. So
  start it in a `setupFirewall` or `beforeTestSuite` hook and stop it in the
  matching cleanup hook. The example configuration does this with smcroute
  2.5 (OpenWRT's `smcroute` package) for `conf/testcases/20-multicast.yaml`
  (the parts of `conf/testsuite.yaml` that are about smcroute):

  ```yaml
  files:
    - files/smcroute.sh:/tmp/smcroute.sh
    - files/smcroute.conf:/tmp/nftestsuite-smcroute.conf
  hooks:
    beforeNetworkSetup:
      - apk add ... smcroute    # on the same line as the other packages
      # the package starts its own service, which would hold the kernel's
      # multicast routing table (only one daemon can have it)
      - /etc/init.d/smcroute disable; /etc/init.d/smcroute stop
    beforeTestSuite:
      - sh /tmp/smcroute.sh start
    afterTestSuite:
      - sh /tmp/smcroute.sh stop
  ```

  `files/smcroute.sh` runs a private `smcrouted -N -i nftestsuite-smcroute`
  (multicast routing only on the interfaces that `files/smcroute.conf` lists),
  stops one left over from an earlier run, and checks that it came up, since
  smcrouted detaches before it sets up routing. `files/smcroute.conf` holds the
  routes (`mroute from testwan source 1.2.3.5 group 239.1.2.3 to testlan`).
  The firewall must allow the stream too (see `files/firewall.sh`). If the
  device already runs smcroute or igmpproxy for real interfaces, configure
  that instance instead. Without multicast routing, every multicast probe
  times out.

### IPv6

IPv6 is tested the same way as IPv4, and the two can be mixed freely in the
same test case: a probe is IPv4 or IPv6 depending on its `destination`. The
example test cases `10-basicwan.yaml` and `30-icmp.yaml` follow each IPv4
probe with its IPv6 counterpart.

- **Addresses.** Give a network IPv6 addresses (with a prefix length) in its
  `local.ipaddress` and `remote.ipaddress` lists, next to or instead of IPv4
  ones. The namespace gets an IPv6 default route via the device's IPv6
  address on the link. The example uses a ULA prefix (`fd00:10:1::/64`) for
  lan and the documentation prefix (`2001:db8:1:2::/64`) for wan.
- **No duplicate address detection.** IPv6 addresses are added with `nodad`,
  and DAD is turned off on the test interfaces (`accept_dad=0`) before they
  come up, so their link-local addresses are usable at once too. Otherwise
  the addresses are "tentative" for a second or two after setup, during which
  the device cannot resolve the namespaces' addresses and the first IPv6
  probes time out.
- **Probes.** A probe's `source` and `expectSource` must be the same family
  as its `destination`, and a test network must have an address of that
  family to send from (both are checked when the configuration is loaded).
  Without NAT, an IPv6 probe arrives from the address it was sent from; when
  a network has several, set `source:` so that `expectSource` knows which.
- **Listeners.** A listener with a `host` (or `multicastGroup`) listens on
  that address's family only. A listener without one listens on IPv4 and
  IPv6 at once (one ncat opens both sockets); before the probes run, the test
  case waits for the families that the test case's probes of the same
  protocol use, limited to those its network has addresses in.
- **ncat.** The same ncat handles both families, picking the family from the
  address. (The old `netcat6:` setting is ignored, with a warning.)
- **Rejects.** A TCP reset counts as `reject`, as does an ICMPv6 "destination
  unreachable" (ncat reports "Permission denied" for "administratively
  prohibited", e.g. `ip6tables ... -j REJECT --reject-with icmp6-adm-prohibited`).
  [ICMP](#icmp-ping) probes ping with `-6`.
- **The firewall.** IPv6 has its own rules (ip6tables, or the `ip6` / `inet`
  families in nftables), so a test of both families tests both rule sets.
  The device must forward IPv6 (`net.ipv6.conf.all.forwarding=1`, the
  OpenWRT default), and an IPv6 firewall must let neighbour discovery
  through (RFC 4890), or nothing works at all. `files/firewall.sh` shows a
  minimal IPv6 rule set without NAT.
- **Broadcast and multicast.** IPv6 has no broadcast. Multicast to `ff00::/8`
  groups works the same way as for IPv4 (joining the group with a `/128`
  `autojoin` address, raising the hop limit), but routing it needs IPv6
  multicast routes in your routing daemon. The example multicast test case
  and `files/smcroute.conf` are IPv4 only.

Test cases run in alphabetical order of their file names, so prefix them with
numbers, as the examples do (`10-basicwan.yaml`, `15-nmapwan.yaml`, `16-nmapwan6.yaml`,
`20-multicast.yaml`, `30-icmp.yaml`, `40-broadcast.yaml`), to control the order.
The name `testcase-functions` is reserved for the shared functions file.
Each probe counts as one **test**, and so does each target of a
[scan](#scans-nmap). By default every test in every test case is
run, even after failures: each failure is reported as it happens, and the run
ends with a summary that counts the tests and lists the failed ones. For
example, with the example test cases, a firewall that rejects tcp/445 instead
of dropping it and drops tcp/25 over IPv6 instead of rejecting it, and an `ip`
command that cannot join multicast groups:

```
[ ERROR ] ==== Test results: 17 passed, 2 failed, 3 not run (of 22 tests in 3 test cases) ====
[ ERROR ] Failed tests:
[ ERROR ]   10-basicwan: probe 7: lan -> 2001:db8:1:2::5 tcp/25: expected reject, got timeout
[ ERROR ]   10-basicwan: probe 8: lan -> 1.2.3.5 tcp/445: expected timeout, got reject
[ ERROR ] Test cases that stopped early because of an error:
[ ERROR ]   20-multicast: could not join multicast group 239.1.2.3 in lan, so no probes were run
```

Tests are "not run" when their test case stopped early because of an error (for
example a listener that could not start); the other test cases still run. With
`--stop-on-failure` (`-x`) the run instead stops at the first failed test or
test case error, and the remaining tests are counted as not run.

Listeners are stopped at the end of every test case, whether it passed, failed
or was interrupted.

### ncat

Listeners and probes use **ncat**, the netcat from Nmap (OpenWRT's `ncat`
package; set `netcat:` in `testsuite.yaml` if it is not on the `PATH` as
`ncat`). Other netcats will not do: each test case checks that
`<netcat> --version` says `Ncat`, and stops with an error otherwise.

- **Listeners.** Each listener is one `ncat -k -n -v -l [-u] [host] port
  --sh-exec RECORDER` that runs for the whole test case. `-k` keeps it
  listening after a connection (TCP) or sender (UDP), instead of exiting or,
  for UDP, locking onto the first sender. For every connection, ncat runs the
  recorder, a one-line shell command that reads the first line (the probe's
  token) and appends it, with the sender's address from `NCAT_REMOTE_ADDR`,
  to the listener's record file. That is how `accept` and `expectSource` are
  decided. `-v` messages go to a log that is shown when a listener cannot
  start.
- **Probes.** TCP probes run `echo <token> | ncat -n -v -w <probeTimeout>
  [-s source] destination port`, which quits once the token is sent. UDP
  probes add `-u`, and keep ncat's input open until the probe is over,
  because ncat only notices an ICMP error (a reject) while it is still
  running. ncat's messages tell the outcomes apart: `Connected to` (TCP:
  the connection was made), `Connection refused.` (a TCP reset, or ICMP port
  unreachable), `Host is unreachable.` (e.g. ICMP admin prohibited),
  `Permission denied.` (ICMPv6 admin prohibited) and `TIMEOUT.` (no answer).
  A `source:` that ncat cannot bind to stops the test case with an error,
  rather than counting as a reject.
- **No DNS.** `-n` is always used, so ncat never tries DNS: inside a test
  network namespace the device's DNS resolver is unreachable, and a lookup
  would stall for seconds.
- **Timing.** The scripts decide when a probe is over: as soon as its token
  reaches a listener, ncat exits by itself, or `probeTimeout` plus half a
  second has passed. The default `probeTimeout` is 2 seconds, because an
  ICMPv6 error is sometimes only sent for the retransmitted TCP SYN, about a
  second after the first.
- **Cleanup.** A recorder keeps running while its connection is open, even
  after its ncat has been stopped. At the end of a test case, everything
  whose command line names one of the test case's record files is killed with
  `pkill` (OpenWRT's `procps-ng-pkill` package; without it the scripts look
  through `/proc` instead).

**UDP rejects** are detected from the ICMP error that a closed port or a
`REJECT` sends back. The kernel rate-limits ICMP errors, so a long burst of
rejected UDP probes to one host could see some of them reported as `timeout`
(ten in a row were fine in testing).

## Requirements

On your workstation:

- Python 3.11 or newer
- [PyYAML](https://pypi.org/project/PyYAML/) and
  [paramiko](https://pypi.org/project/paramiko/)

On the device (Linux test system or OpenWRT):

- SSH access as `root` (or as a user with passwordless sudo and `sudo: true`,
  see [Other Linux hosts](#other-linux-hosts)), either with an SSH key or a
  password
- An `ip` command with network namespace support (`ip netns`), the
  `kmod-veth` kernel module and ncat (`ncat`, which pulls in `libpcap1`; see
  [ncat](#ncat)), plus `pkill` (`procps-ng-pkill`) for the cleanup. These can
  be installed by a `beforeNetworkSetup` hook, as in the example
  configuration.
- For [ICMP](#icmp-ping) probes: `ping` (busybox's is enough), plus `nft` for
  `expectSource` on them.
- For [IPv6](#ipv6): `ip6tables` (`ip6tables-nft`) if the firewall script
  uses it.
- For [scans](#scans-nmap): `nmap` (the `nmap` package, about 12 MiB installed;
  `nmap-ssl` and `nmap-full` work too).
- For [multicast](#multicast) probes only: an `ip` with the `autojoin` address
  flag (`ip-full` or `ip-tiny`), `nft` or iptables with the `TTL` target, and a
  multicast routing daemon such as `smcroute`.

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

The scripts need root on the device: they create network namespaces and
veths, the firewall hooks load rules, and scans use raw sockets. Connect as
`root`, or, as a user with passwordless sudo, set `sudo: true`:

```yaml
testsuite:
  username: tester
  sudo: true   # run the scripts on the device with 'sudo -n' (default: false)
```

With `sudo: true` the test suite script (and the cleanup script) run as root
with `sudo -n`, and so do the hooks, which therefore need no `sudo` of their
own. The log, status and runner PID files in `/tmp` stay the SSH user's.
Before uploading anything, nftestsuite checks that `sudo -n true` works and
stops with exit code 100 if it does not: there is no terminal to ask for a
password on, so the user needs `NOPASSWD` in sudoers.

### Other Linux hosts

nftestsuite was written for just about any Linux system, including
Debian/Ubuntu, or OpenWRT.  The example configuration is for an OpenWRT
system, so for Debian/Ubuntu as an example, you will want to change:

- Unless you log in as `root`, set `sudo: true` (see above).
- Install the tools with the distribution's package manager in a
  `beforeNetworkSetup` hook, non-interactively, e.g.
  `DEBIAN_FRONTEND=noninteractive apt-get install -y iproute2 iptables nftables ncat nmap smcroute`.
  For multicast, also stop and disable the distribution's own `smcroute`
  service there (`systemctl disable smcroute; systemctl stop smcroute`), as
  only one multicast routing daemon can run at a time.
- **Do not use `files/firewall.sh`.** It is for OpenWRT: it accepts input
  only from `lo` and `br-lan` and drops everything else, so on a host whose
  SSH connection arrives on another interface it cuts that connection and
  locks you out until the rules are removed from the console.
  `files/firewall-linux.sh` has the same rules for the test networks, but
  accepts everything that does not arrive on a test network's veth (any
  interface not matching `test+`), before it sets the input policy to DROP.
  Its `stop` argument, for the `cleanupFirewall` hook, removes the rules
  again, sets every policy to ACCEPT and restores IP forwarding. Both scripts
  flush every iptables table, so neither suits a host whose own iptables
  rules (e.g. ufw's or Docker's) must stay.
- Whatever firewall you test, make sure it still accepts SSH from your
  workstation on the interface it arrives on (see
  [Surviving network interruptions](#surviving-network-interruptions)).

```yaml
  files:
    - files/firewall-linux.sh:/tmp/firewall-linux.sh
  hooks:
    setupFirewall:
      - sh /tmp/firewall-linux.sh start
    cleanupFirewall:
      - sh /tmp/firewall-linux.sh stop
```

## Usage

```sh
nftestsuite [-c CONFIG] [-t LIST] [-o OUTPUT] [-x] [--prevent-cleanup] [-n] [-v]
nftestsuite --cleanup [-c CONFIG] [-o OUTPUT] [-n] [-v]
```

| Option              | Description                                                                 |
|---------------------|-----------------------------------------------------------------------------|
| `-c`, `--config`    | Test suite configuration (default `conf/testsuite.yaml`)                    |
| `-t`, `--tests LIST` | Run only these test cases: a comma-separated list of names and/or file paths (see [Running only some test cases](#running-only-some-test-cases)). May be given more than once. |
| `-o`, `--output`    | Where to write the generated script (default `build/testsuite.sh`). The test case scripts go in `testcases/` next to it, and the device output is saved next to it with a `.log` suffix. |
| `-x`, `--stop-on-failure` | Stop at the first failed test (probe) instead of running all the tests |
| `--prevent-cleanup` | Skip all cleanup at the end of the run and leave the device as it is, for debugging |
| `--cleanup`         | Run no tests: only clean up what a `--prevent-cleanup` run left behind, using the same configuration. The cleanup script is written next to `--output` as `cleanup.sh`. Cannot be combined with `-x`, `--tests` or `--prevent-cleanup`. |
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

# Keep the networks and firewall after the run to look around, then clean up
nftestsuite --prevent-cleanup
nftestsuite --cleanup
```

### Running only some test cases

`--tests` runs only the test cases it lists, instead of every file in the
test case directory. It takes a comma-separated list; each entry is either:

- a **name** (no `/` in it): `NAME` runs `NAME.yaml` (or `NAME.yml`) from the
  test case directory (`testcases:`, see [Test cases](#test-cases)). `NAME.yaml` works too;
- a **path** (any entry with a `/`): that file, absolute or relative to the
  current directory, even outside the test case directory. Use `./file.yaml`
  for a file in the current directory.

```sh
# One test case from conf/testcases/
nftestsuite --tests 30-icmp
nftestsuite --tests 30-icmp.yaml                  # the same

# A file by its path
nftestsuite --tests $PWD/conf/testcases/30-icmp.yaml
nftestsuite --tests ~/drafts/new-rule.yaml        # (a file of your own) outside the test case directory

# Several, mixing names and paths (spaces around entries are ignored)
nftestsuite --tests "10-basicwan, conf/testcases/30-icmp.yaml"
nftestsuite --tests 10-basicwan --tests 30-icmp   # same as --tests 10-basicwan,30-icmp
nftestsuite -t 10-basicwan,30-icmp                # -t is short for --tests
```

A name that is not found is reported with the files that were tried:

```
[ ERROR ] Configuration error: --tests: no test case 'nosuch' (tried .../conf/testcases/nosuch.yaml, .../conf/testcases/nosuch.yml); to use a file outside .../conf/testcases, give its path, e.g. ./nosuch.yaml
```

- Every entry is checked before anything runs: a name or file that does not
  exist, or a test case that fails validation, is a configuration error (exit
  code 100) and no test case runs.
- The selected test cases still run in alphabetical order of their names, not
  in the order given.
- The same file given more than once runs once. Two *different* files with
  the same name (e.g. `10-basicwan` from the test case directory and a copy
  you made, `./10-basicwan.yaml`) are refused, because test cases are stored
  on the device by name.
- Only the selected test cases are generated (in `build/testcases/`) and
  uploaded, and the summary counts only their tests.

### Output

All messages, both from the program and from the script on the device, use
the format:

```
[2026-11-23 20:25:06] [ INFO ] ==== Step 2/9: Network namespace setup ====
```

Messages from a test case are prefixed with its name, and each probe is
reported as `PASS` or `FAIL` with the expected and actual outcome:

```
[2026-11-25 20:28:26] [ INFO ] [10-basicwan] PASS probe 1: lan -> 1.2.3.5 tcp/22: expected accept from 1.2.3.4, got accept from 1.2.3.4
[2026-11-25 20:28:31] [ ERROR ] [10-basicwan] FAIL probe 8: lan -> 1.2.3.5 tcp/445: expected timeout, got reject
```

Output printed by hook commands is passed through as `INFO` messages.

### Interrupting a run

Pressing **Ctrl-C** once asks the script on the device to stop and clean up.
Its output keeps coming while it unwinds. The script reacts once the command
it is currently running has finished. Pressing Ctrl-C a second time stops the
runner from waiting; the script itself carries on (and cleans up) on the
device, with its output in `/tmp/nftestsuite.log`.

Only one test suite run or cleanup can run on a device at a time. This is
enforced with the lock file `/tmp/nftestsuite.pid` on the device.

## Exit codes

`nftestsuite` exits with the generated script's exit code, so scripts and CI
jobs can tell where a run failed. When more than one step fails, the first
failure determines the code.

| Code | Meaning                                                           |
|------|-------------------------------------------------------------------|
| 0    | Success                                                           |
| 1    | Internal error                                                    |
| 9    | Another test suite run or cleanup is already in progress on the device |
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
lists them. So can a single test case (`sh /tmp/testcases/10-basicwan.sh`) once the
networks are set up: it exits with 0 (passed), 1 (failed: a probe did not
behave as expected) or 2 (failed with an error before all probes ran).

## Project layout

```
conf/testsuite.yaml        example test suite configuration
conf/testcases/            test case files
files/                     example files copied to the device (firewall.sh for
                           OpenWRT, firewall-linux.sh for other Linux hosts)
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
