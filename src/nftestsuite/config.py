"""Loading and validation of testsuite.yaml and the test case files."""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

log = logging.getLogger(__name__)

# Hook names, in the order they run.  Setup hooks abort the run on the first
# failing command; cleanup hooks run every command and then report failure.
SETUP_HOOKS = ("beforeNetworkSetup", "setupFirewall", "beforeTestSuite")
CLEANUP_HOOKS = ("afterTestSuite", "cleanupFirewall", "afterNetworkCleanup")
HOOK_NAMES = SETUP_HOOKS + CLEANUP_HOOKS

IFNAME_MAX_LEN = 15  # Linux IFNAMSIZ - 1
DEFAULT_REMOTE_IFNAME = "eth0"
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_KNOWN_KEYS = {"host", "port", "username", "password", "sudo", "netcat", "ping", "nmap", "probeTimeout",
               "testcases", "networks", "files", "hooks"}
# Settings of earlier versions that are no longer read: accepted with a
# warning, and ignored.
_RETIRED_KEYS = {
    "preventCleanup": "it is now the --prevent-cleanup command line option "
                      "(and --cleanup cleans up after such a run)",
    "netcat6": "ncat handles IPv6 itself, so the 'netcat' command is used for IPv6 too",
    "netcatBroadcast": "ncat allows broadcasts by itself",
}
DEFAULT_NETCAT = "ncat"
DEFAULT_PROBE_TIMEOUT = 2
DEFAULT_TESTCASES_DIR = "testcases"  # relative to the directory of testsuite.yaml
DEFAULT_NMAP = "nmap"
_LISTENER_KEYS = {"network", "host", "protocol", "port", "multicastGroup"}
_PROBE_KEYS = {"network", "source", "destination", "protocol", "port", "expect", "expectSource", "type", "ttl"}
_SCAN_KEYS = {"network", "source", "targets", "protocol", "ports", "expect", "minRate"}
# Scans (nmap): each scanned port's outcome, in the probes' vocabulary
# (accept = open, reject = closed or an ICMP error, timeout = no answer)
SCAN_OUTCOMES = ("accept", "reject", "timeout")
_SCAN_EXPECT_KEYS = set(SCAN_OUTCOMES) | {"default"}
SCAN_PROTOCOLS = ("tcp",)  # nmap's UDP scan cannot tell an open port from a dropped one
DEFAULT_SCAN_PORTS = "1-1024"
DEFAULT_SCAN_EXPECT = "timeout"
PROTOCOLS = ("tcp", "udp")  # listeners
# Probes can also ping: "icmp" sends an ICMP echo request (no port, no
# listener: the destination's kernel answers it).
PROBE_PROTOCOLS = PROTOCOLS + ("icmp",)
RESERVED_TESTCASE_NAME = "testcase-functions"  # testcase-functions.sh is the shared library
EXPECTATIONS = ("accept", "reject", "timeout")
# Probe types.  Broadcast and multicast probes are UDP only and cannot be
# "reject"ed: nothing answers a broadcast or multicast datagram with an error.
# (Unicast UDP can: ncat reports the ICMP error that a REJECT, or a closed
# port, sends back.)
PROBE_TYPES = ("unicast", "broadcast", "multicast")
CAST_EXPECTATIONS = ("accept", "timeout")
DEFAULT_MULTICAST_TTL = 8
# Listeners and probes with "network: main" run in the device's own network
# namespace rather than in one of the test networks.
MAIN_NETWORK = "main"

IPInterface = ipaddress.IPv4Interface | ipaddress.IPv6Interface
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Network:
    name: str
    local_ifname: str
    local_addresses: tuple[IPInterface, ...]
    remote_ifname: str
    remote_addresses: tuple[IPInterface, ...]
    default_route: bool


@dataclass(frozen=True)
class FileCopy:
    source: Path
    destination: str


@dataclass(frozen=True)
class Listener:
    network: str  # a test network's name, or MAIN_NETWORK
    protocol: str
    port: int
    host: IPAddress | None
    multicast_group: IPAddress | None = None


@dataclass(frozen=True)
class Probe:
    network: str
    destination: IPAddress
    protocol: str
    port: int | None  # None for icmp
    expect: str
    source: IPAddress | None = None
    expect_source: IPAddress | None = None
    type: str = "unicast"
    ttl: int | None = None  # multicast only: TTL / hop limit to send with
    # icmp with expectSource only: the test network that has the destination
    # address, where the echo request's source is checked
    destination_network: str | None = None


PortRanges = tuple[tuple[int, int], ...]  # sorted, non-overlapping (first, last) ranges


@dataclass(frozen=True)
class Scan:
    """An nmap scan of one or more targets.  Each target is one test: it
    passes if every scanned port has the expected outcome."""
    network: str
    targets: tuple[IPAddress, ...]
    protocol: str
    ports: PortRanges  # everything scanned: 'ports' plus every port named under 'expect'
    expect: dict[str, PortRanges]  # outcome -> ports with that outcome
    default: str  # the outcome of every other scanned port
    source: IPAddress | None = None
    min_rate: int | None = None  # nmap --min-rate: packets per second to send at least

    @property
    def port_count(self) -> int:
        return sum(last - first + 1 for first, last in self.ports)


@dataclass(frozen=True)
class TestCase:
    name: str
    path: Path
    listeners: tuple[Listener, ...]
    probes: tuple[Probe, ...]
    scans: tuple[Scan, ...] = ()

    @property
    def test_count(self) -> int:
        """How many tests the test case has: one per probe, one per scan target."""
        return len(self.probes) + sum(len(s.targets) for s in self.scans)


@dataclass(frozen=True)
class TestSuiteConfig:
    path: Path
    host: str
    port: int
    username: str
    password: str | None
    netcat: str
    probe_timeout: int
    networks: tuple[Network, ...]
    files: tuple[FileCopy, ...]
    hooks: dict[str, tuple[str, ...]]
    testcases_dir: Path
    ping: str = "ping"
    nmap: str = DEFAULT_NMAP
    sudo: bool = False  # run the generated scripts with 'sudo -n' (a non-root SSH user)

    def network(self, name: str) -> Network | None:
        """The test network with this name (None for MAIN_NETWORK or an unknown name)."""
        return next((n for n in self.networks if n.name == name), None)


def _load_yaml(path: Path) -> Any:
    try:
        with path.open() as f:
            return yaml.safe_load(f)
    except OSError as e:
        raise ConfigError(f"cannot read {path}: {e}") from e
    except yaml.YAMLError as e:
        raise ConfigError(f"invalid YAML in {path}: {e}") from e


def _expect(value: Any, typ: type | tuple[type, ...], where: str) -> Any:
    if not isinstance(value, typ):
        names = typ.__name__ if isinstance(typ, type) else " or ".join(t.__name__ for t in typ)
        raise ConfigError(f"{where}: expected {names}, got {type(value).__name__}")
    return value


def _check_name(value: Any, where: str) -> str:
    _expect(value, str, where)
    if not _NAME_RE.match(value):
        raise ConfigError(f"{where}: {value!r} may only contain letters, digits, '_', '.' and '-'")
    return value


def _check_ifname(value: Any, where: str) -> str:
    _check_name(value, where)
    if len(value) > IFNAME_MAX_LEN:
        raise ConfigError(f"{where}: interface name {value!r} is longer than {IFNAME_MAX_LEN} characters")
    return value


def _parse_addresses(value: Any, where: str) -> tuple[IPInterface, ...]:
    if value is None:
        return ()
    items = [value] if isinstance(value, str) else _expect(value, list, where)
    result = []
    for i, item in enumerate(items):
        item_where = f"{where}[{i}]" if not isinstance(value, str) else where
        _expect(item, str, item_where)
        if "/" not in item:
            raise ConfigError(f"{item_where}: {item!r} must include a prefix length, e.g. 10.0.0.1/24")
        try:
            result.append(ipaddress.ip_interface(item))
        except ValueError as e:
            raise ConfigError(f"{item_where}: {e}") from e
    return tuple(result)


def _parse_network(raw: Any, index: int) -> Network:
    where = f"networks[{index}]"
    _expect(raw, dict, where)
    name = _check_name(raw.get("name"), f"{where}.name")
    if name == MAIN_NETWORK:
        raise ConfigError(f"{where}.name: {MAIN_NETWORK!r} is reserved for the device's own network "
                          "(used as 'network: main' in test cases)")
    local = _expect(raw.get("local"), dict, f"{where}.local")
    remote = _expect(raw.get("remote") or {}, dict, f"{where}.remote")
    remote_ifname = _check_ifname(remote.get("ifname", DEFAULT_REMOTE_IFNAME), f"{where}.remote.ifname")
    if remote_ifname == "lo":
        raise ConfigError(f"{where}.remote.ifname: 'lo' is reserved for the namespace's loopback interface")
    default_route = _expect(remote.get("defaultRoute", True), bool, f"{where}.remote.defaultRoute")
    net = Network(
        name=name,
        local_ifname=_check_ifname(local.get("ifname"), f"{where}.local.ifname"),
        local_addresses=_parse_addresses(local.get("ipaddress"), f"{where}.local.ipaddress"),
        remote_ifname=remote_ifname,
        remote_addresses=_parse_addresses(remote.get("ipaddress"), f"{where}.remote.ipaddress"),
        default_route=default_route,
    )
    # The namespace's default route (one per address family) goes via the
    # device's address of the same family on the link.
    for version in (4, 6):
        if (any(a.version == version for a in net.remote_addresses)
                and not any(a.version == version for a in net.local_addresses)):
            log.warning("%s: network %r has IPv%d addresses inside its namespace but none on the device side "
                        "(local.ipaddress), so its IPv%d traffic can only reach its own subnet",
                        where, name, version, version)
    return net


def _resolve_source(source: str, config_dir: Path) -> Path:
    """Resolve a local file relative to the CWD, falling back to the config directory."""
    path = Path(source).expanduser()
    candidates = [path] if path.is_absolute() else [Path.cwd() / path, config_dir / path]
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    tried = ", ".join(str(c) for c in candidates)
    raise ConfigError(f"local file {source!r} not found (tried {tried})")


def _parse_file(raw: Any, index: int, config_dir: Path) -> FileCopy:
    where = f"files[{index}]"
    _expect(raw, str, where)
    source, sep, dest = raw.partition(":")
    if not sep or not source or not dest:
        raise ConfigError(f"{where}: expected 'local/path:/remote/path', got {raw!r}")
    if not dest.startswith("/"):
        raise ConfigError(f"{where}: remote path {dest!r} must be absolute")
    return FileCopy(source=_resolve_source(source, config_dir), destination=dest)


def _parse_hooks(raw: Any) -> dict[str, tuple[str, ...]]:
    raw = _expect(raw or {}, dict, "hooks")
    unknown = set(raw) - set(HOOK_NAMES)
    if unknown:
        raise ConfigError(f"hooks: unknown hook(s) {', '.join(sorted(unknown))}; valid hooks are {', '.join(HOOK_NAMES)}")
    hooks = {}
    for name in HOOK_NAMES:
        value = raw.get(name)
        if value is None:
            commands = []
        elif isinstance(value, str):
            commands = [value]
        else:
            commands = _expect(value, list, f"hooks.{name}")
        for i, cmd in enumerate(commands):
            _expect(cmd, str, f"hooks.{name}[{i}]")
        hooks[name] = tuple(commands)
    return hooks


def _parse_testcases_dir(raw: Any, config_dir: Path) -> Path:
    """testsuite.testcases: absolute, or relative to the directory of testsuite.yaml (not the CWD)."""
    value = _expect(raw, str, "testcases")
    if not value.strip():
        raise ConfigError("testcases: must be a directory, e.g. 'testcases'")
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = config_dir / path
    return path.resolve()


def _check_unique(networks: tuple[Network, ...]) -> None:
    seen: dict[str, str] = {}
    for net in networks:
        for kind, value in (("namespace", net.name), ("interface", net.local_ifname)):
            key = f"{kind}:{value}"
            if key in seen:
                raise ConfigError(f"networks: duplicate {kind} name {value!r}")
            seen[key] = net.name


def load_config(path: Path) -> TestSuiteConfig:
    log.debug("Loading test suite configuration from %s", path)
    doc = _expect(_load_yaml(path), dict, str(path))
    raw = _expect(doc.get("testsuite"), dict, "testsuite")
    for key in sorted(set(raw) - _KNOWN_KEYS):
        if key in _RETIRED_KEYS:
            log.warning("Ignoring testsuite.%s, which is no longer used: %s. Remove it from %s",
                        key, _RETIRED_KEYS[key], path)
        else:
            log.warning("Ignoring unknown configuration key testsuite.%s", key)

    host = _expect(raw.get("host"), str, "host")
    port = _expect(raw.get("port", 22), int, "port")
    password = raw.get("password")
    if password is not None:
        password = str(_expect(password, (str, int), "password"))
    sudo = _expect(raw.get("sudo", False), bool, "sudo")

    networks = tuple(_parse_network(n, i) for i, n in enumerate(_expect(raw.get("networks") or [], list, "networks")))
    _check_unique(networks)

    probe_timeout = _expect(raw.get("probeTimeout", DEFAULT_PROBE_TIMEOUT), int, "probeTimeout")
    if isinstance(probe_timeout, bool) or probe_timeout < 1:
        raise ConfigError("probeTimeout: must be a whole number of seconds, at least 1")

    config_dir = path.resolve().parent
    testcases_dir = _parse_testcases_dir(raw.get("testcases", DEFAULT_TESTCASES_DIR), config_dir)
    files = tuple(_parse_file(f, i, config_dir) for i, f in enumerate(_expect(raw.get("files") or [], list, "files")))

    config = TestSuiteConfig(
        path=path.resolve(),
        host=host,
        port=port,
        username=_expect(raw.get("username", "root"), str, "username"),
        password=password,
        sudo=sudo,
        netcat=_expect(raw.get("netcat", DEFAULT_NETCAT), str, "netcat"),
        ping=_expect(raw.get("ping", "ping"), str, "ping"),
        nmap=_expect(raw.get("nmap", DEFAULT_NMAP), str, "nmap"),
        probe_timeout=probe_timeout,
        networks=networks,
        files=files,
        hooks=_parse_hooks(raw.get("hooks")),
        testcases_dir=testcases_dir,
    )
    log.info(
        "Loaded configuration: host %s, %d network(s), %d file(s), %d hook command(s)",
        config.host, len(networks), len(files), sum(len(c) for c in config.hooks.values()),
    )
    return config


def _parse_port(value: Any, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ConfigError(f"{where}: expected a port number between 1 and 65535, got {value!r}")
    return value


def _parse_choice(value: Any, choices: tuple[str, ...], where: str) -> str:
    if value not in choices:
        raise ConfigError(f"{where}: expected one of {', '.join(choices)}, got {value!r}")
    return value


def _parse_ip(value: Any, where: str) -> IPAddress:
    _expect(value, str, where)
    try:
        return ipaddress.ip_address(value)
    except ValueError as e:
        raise ConfigError(f"{where}: {e}") from e


def _parse_network_ref(value: Any, networks: dict[str, Network], where: str) -> Network | None:
    """Resolve a test case's network: a configured test network, or None for
    MAIN_NETWORK (the device's own network namespace)."""
    _expect(value, str, where)
    if value == MAIN_NETWORK:
        return None
    if value not in networks:
        raise ConfigError(f"{where}: unknown network {value!r}; configured networks are "
                          f"{', '.join(networks) or 'none'} (or {MAIN_NETWORK!r} for the device itself)")
    return networks[value]


def _check_own_address(addr: IPAddress, net: Network | None, where: str, purpose: str) -> None:
    """Check that a test network's namespace has the address (nothing is
    known about the device's own addresses, so anything goes in main)."""
    if net is not None and addr not in {a.ip for a in net.remote_addresses}:
        raise ConfigError(
            f"{where}: {addr} is not one of the addresses of network {net.name!r} "
            f"({', '.join(str(a.ip) for a in net.remote_addresses) or 'none'}), so {purpose}"
        )


def _warn_unknown(raw: dict, known: set[str], where: str) -> None:
    for key in sorted(set(raw) - known):
        log.warning("%s: ignoring unknown key %r", where, key)


def _parse_listener(raw: Any, networks: dict[str, Network], where: str) -> Listener:
    _expect(raw, dict, where)
    _warn_unknown(raw, _LISTENER_KEYS, where)
    net = _parse_network_ref(raw.get("network"), networks, f"{where}.network")
    protocol = _parse_choice(raw.get("protocol"), PROTOCOLS, f"{where}.protocol")
    host = None
    if raw.get("host") is not None:
        host = _parse_ip(raw["host"], f"{where}.host")
        _check_own_address(host, net, f"{where}.host", "nothing could bind to it")
    group = None
    if raw.get("multicastGroup") is not None:
        group = _parse_ip(raw["multicastGroup"], f"{where}.multicastGroup")
        if not group.is_multicast:
            raise ConfigError(f"{where}.multicastGroup: {group} is not a multicast address")
        if protocol != "udp":
            raise ConfigError(f"{where}.multicastGroup: multicast listeners must use protocol udp")
        if net is None:
            raise ConfigError(f"{where}.multicastGroup: multicast listeners must be in a test network, "
                              f"not in {MAIN_NETWORK!r} (joining the group would change the device's interfaces)")
        if host is not None:
            raise ConfigError(f"{where}: a multicast listener cannot have a host: a socket bound to {host} "
                              "would not receive the group's packets")
    return Listener(
        network=MAIN_NETWORK if net is None else net.name,
        protocol=protocol,
        port=_parse_port(raw.get("port"), f"{where}.port"),
        host=host,
        multicast_group=group,
    )


_LIMITED_BROADCAST = ipaddress.IPv4Address("255.255.255.255")


def _parse_probe(raw: Any, networks: dict[str, Network], where: str) -> Probe:
    _expect(raw, dict, where)
    _warn_unknown(raw, _PROBE_KEYS, where)
    net = _parse_network_ref(raw.get("network"), networks, f"{where}.network")
    source = None
    if raw.get("source") is not None:
        source = _parse_ip(raw["source"], f"{where}.source")
        _check_own_address(source, net, f"{where}.source", "no probe could be sent from it")
    destination = _parse_ip(raw.get("destination"), f"{where}.destination")
    protocol = _parse_choice(raw.get("protocol"), PROBE_PROTOCOLS, f"{where}.protocol")
    family = f"IPv{destination.version}"
    if source is not None and source.version != destination.version:
        raise ConfigError(f"{where}.source: {source} and the destination {destination} are not the same "
                          "address family (IPv4 and IPv6 probes are separate probes)")
    if net is not None and not any(a.version == destination.version for a in net.remote_addresses):
        raise ConfigError(f"{where}.network: network {net.name!r} has no {family} address, so it cannot send "
                          f"to {destination} (add one to its remote ipaddress list in testsuite.yaml)")

    # The type defaults to what the destination address says it is; only a
    # subnet broadcast address (e.g. 10.0.0.255) needs "type: broadcast".
    if raw.get("type") is None:
        if destination.is_multicast:
            kind = "multicast"
        elif destination == _LIMITED_BROADCAST:
            kind = "broadcast"
        else:
            kind = "unicast"
    else:
        kind = _parse_choice(raw["type"], PROBE_TYPES, f"{where}.type")
    if kind == "multicast" and not destination.is_multicast:
        raise ConfigError(f"{where}.destination: {destination} is not a multicast address")
    if kind != "multicast" and destination.is_multicast:
        raise ConfigError(f"{where}.destination: {destination} is a multicast address, but the probe has type {kind}")
    if kind == "broadcast" and destination.version != 4:
        raise ConfigError(f"{where}.destination: broadcast probes need an IPv4 address (IPv6 has no broadcast)")
    if kind != "unicast" and protocol != "udp":
        raise ConfigError(f"{where}.protocol: {kind} probes must use protocol udp")

    port = None
    if protocol == "icmp":
        if raw.get("port") is not None:
            raise ConfigError(f"{where}.port: icmp probes have no port (they send an ICMP echo request)")
    else:
        port = _parse_port(raw.get("port"), f"{where}.port")

    expect = _parse_choice(raw.get("expect"), CAST_EXPECTATIONS if kind != "unicast" else EXPECTATIONS,
                           f"{where}.expect")

    ttl = None
    if raw.get("ttl") is not None:
        if kind != "multicast":
            raise ConfigError(f"{where}.ttl: only multicast probes can set a TTL")
        ttl = raw["ttl"]
        if isinstance(ttl, bool) or not isinstance(ttl, int) or not 1 <= ttl <= 255:
            raise ConfigError(f"{where}.ttl: expected a number between 1 and 255, got {ttl!r}")
    elif kind == "multicast":
        ttl = DEFAULT_MULTICAST_TTL
    if kind == "multicast" and net is None:
        raise ConfigError(f"{where}.network: multicast probes must be sent from a test network, not from "
                          f"{MAIN_NETWORK!r} (raising their TTL needs a firewall rule in the sender's namespace)")

    expect_source = None
    if raw.get("expectSource") is not None:
        expect_source = _parse_ip(raw["expectSource"], f"{where}.expectSource")
        if expect_source.version != destination.version:
            raise ConfigError(f"{where}.expectSource: {expect_source} and the destination {destination} "
                              "are not the same address family")

    # An echo request's source is checked where it arrives: in the namespace
    # of the test network that has the destination address (there is no
    # listener to ask).  expectSource is ignored unless the probe expects
    # accept, as for tcp and udp, so it only matters then.
    destination_network = None
    if protocol == "icmp" and expect_source is not None and expect == "accept":
        dest_net = next((n for n in networks.values() if destination in {a.ip for a in n.remote_addresses}), None)
        if dest_net is None:
            raise ConfigError(
                f"{where}.expectSource: for an icmp probe, the destination {destination} must be one of a test "
                "network's addresses (the echo request's source is checked in that network's namespace)")
        destination_network = dest_net.name
    return Probe(
        network=MAIN_NETWORK if net is None else net.name,
        source=source,
        destination=destination,
        protocol=protocol,
        port=port,
        expect=expect,
        expect_source=expect_source,
        type=kind,
        ttl=ttl,
        destination_network=destination_network,
    )


def _merge_ranges(ranges: list[tuple[int, int]]) -> PortRanges:
    merged: list[tuple[int, int]] = []
    for first, last in sorted(ranges):
        if merged and first <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], last))
        else:
            merged.append((first, last))
    return tuple(merged)


def _parse_port_list(value: Any, where: str) -> PortRanges:
    """Ports as nmap writes them: a number, "1-1024,8080", or a list of
    numbers and such strings."""
    items = value if isinstance(value, list) else [value]
    ranges = []
    for item in items:
        if isinstance(item, bool) or not isinstance(item, (int, str)):
            raise ConfigError(f"{where}: expected port numbers or ranges such as 22, '1-1024' or '22,80,8000-8100', got {item!r}")
        for part in str(item).split(","):
            part = part.strip()
            first, sep, last = part.partition("-")
            try:
                lo = int(first)
                hi = int(last) if sep else lo
            except ValueError:
                raise ConfigError(f"{where}: {part!r} is not a port or a range of ports (e.g. 22 or 1-1024)") from None
            if not 1 <= lo <= hi <= 65535:
                raise ConfigError(f"{where}: {part!r} is not a valid port or range (ports are 1 to 65535, low-high)")
            ranges.append((lo, hi))
    if not ranges:
        raise ConfigError(f"{where}: no ports given")
    return _merge_ranges(ranges)


def format_ports(ranges: PortRanges) -> str:
    """Port ranges as nmap's -p option takes them, e.g. 1-1024,8080."""
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in ranges)


def _overlap(a: PortRanges, b: PortRanges) -> PortRanges:
    return tuple((max(x1, y1), min(x2, y2)) for x1, x2 in a for y1, y2 in b if max(x1, y1) <= min(x2, y2))


def _parse_scan(raw: Any, networks: dict[str, Network], where: str) -> Scan:
    _expect(raw, dict, where)
    _warn_unknown(raw, _SCAN_KEYS, where)
    net = _parse_network_ref(raw.get("network"), networks, f"{where}.network")
    protocol = raw.get("protocol", "tcp")
    if protocol == "udp":
        raise ConfigError(f"{where}.protocol: only tcp can be scanned: nmap cannot tell an open UDP port from one "
                          "whose packets are dropped (both are 'open|filtered'), and UDP scans are very slow")
    protocol = _parse_choice(protocol, SCAN_PROTOCOLS, f"{where}.protocol")

    raw_targets = raw.get("targets")
    if raw_targets is None:
        raise ConfigError(f"{where}.targets: missing (the addresses to scan)")
    raw_targets = raw_targets if isinstance(raw_targets, list) else [raw_targets]
    if not raw_targets:
        raise ConfigError(f"{where}.targets: no addresses given")
    targets = []
    for i, item in enumerate(raw_targets):
        target = _parse_ip(item, f"{where}.targets[{i}]")
        if target.is_multicast or target == _LIMITED_BROADCAST:
            raise ConfigError(f"{where}.targets[{i}]: {target} is not a unicast address")
        if net is not None and not any(a.version == target.version for a in net.remote_addresses):
            raise ConfigError(f"{where}.network: network {net.name!r} has no IPv{target.version} address, so it "
                              f"cannot scan {target} (add one to its remote ipaddress list in testsuite.yaml)")
        if target in targets:
            raise ConfigError(f"{where}.targets[{i}]: {target} is listed twice")
        targets.append(target)

    source = None
    if raw.get("source") is not None:
        source = _parse_ip(raw["source"], f"{where}.source")
        _check_own_address(source, net, f"{where}.source", "no scan could be sent from it")
        for target in targets:
            if target.version != source.version:
                raise ConfigError(f"{where}.source: {source} and the target {target} are not the same address "
                                  "family (scan IPv4 and IPv6 targets in separate scans to give each a source)")

    raw_expect = _expect(raw.get("expect") or {}, dict, f"{where}.expect")
    for key in sorted(set(raw_expect) - _SCAN_EXPECT_KEYS):
        raise ConfigError(f"{where}.expect: unknown key {key!r}; expected {', '.join(SCAN_OUTCOMES)} (lists of "
                          "ports) and default")
    default = _parse_choice(raw_expect.get("default", DEFAULT_SCAN_EXPECT), SCAN_OUTCOMES, f"{where}.expect.default")
    expect: dict[str, PortRanges] = {}
    for outcome in SCAN_OUTCOMES:
        if raw_expect.get(outcome) is not None:
            expect[outcome] = _parse_port_list(raw_expect[outcome], f"{where}.expect.{outcome}")
    outcomes = list(expect)
    for i, first in enumerate(outcomes):
        for second in outcomes[i + 1:]:
            both = _overlap(expect[first], expect[second])
            if both:
                raise ConfigError(f"{where}.expect: port(s) {format_ports(both)} are listed under both "
                                  f"{first} and {second}")

    ports = _parse_port_list(raw.get("ports", DEFAULT_SCAN_PORTS), f"{where}.ports")
    # Every port named under expect is scanned, even if 'ports' leaves it out
    ports = _merge_ranges(list(ports) + [r for ranges in expect.values() for r in ranges])
    # nmap --min-rate: unset leaves nmap's own (-T4) pacing
    min_rate = raw.get("minRate")
    if min_rate is not None and (isinstance(min_rate, bool) or not isinstance(min_rate, int) or min_rate < 1):
        raise ConfigError(f"{where}.minRate: expected a whole number of packets per second, at least 1, "
                          f"got {min_rate!r}")
    return Scan(
        network=MAIN_NETWORK if net is None else net.name,
        targets=tuple(targets),
        protocol=protocol,
        ports=ports,
        expect=expect,
        default=default,
        source=source,
        min_rate=min_rate,
    )


def _parse_testcase(path: Path, networks: dict[str, Network]) -> TestCase:
    name = path.stem
    if not _NAME_RE.match(name):
        raise ConfigError(f"{path}: test case file names may only contain letters, digits, '_', '.' and '-'")
    if name == RESERVED_TESTCASE_NAME:
        raise ConfigError(f"{path}: the name {name!r} is reserved for the shared test case functions")
    doc = _expect(_load_yaml(path), dict, str(path))
    raw = _expect(doc.get("testcase"), dict, f"{path}: testcase")
    _warn_unknown(raw, {"listeners", "probe", "scan"}, f"{path}: testcase")
    listeners = tuple(
        _parse_listener(item, networks, f"{path}: listeners[{i}]")
        for i, item in enumerate(_expect(raw.get("listeners") or [], list, f"{path}: listeners"))
    )
    probes = tuple(
        _parse_probe(item, networks, f"{path}: probe[{i}]")
        for i, item in enumerate(_expect(raw.get("probe") or [], list, f"{path}: probe"))
    )
    scans = tuple(
        _parse_scan(item, networks, f"{path}: scan[{i}]")
        for i, item in enumerate(_expect(raw.get("scan") or [], list, f"{path}: scan"))
    )
    if not probes and not scans:
        raise ConfigError(f"{path}: test case has no probes and no scans")
    return TestCase(name=name, path=path, listeners=listeners, probes=probes, scans=scans)


def load_testcases(directory: Path, config: TestSuiteConfig) -> list[TestCase]:
    """Load and validate the test case files, sorted by file name."""
    if not directory.is_dir():
        raise ConfigError(f"test case directory {directory} does not exist (set it with testsuite.testcases "
                          f"in the configuration)")
    networks = {net.name: net for net in config.networks}
    paths = sorted((p for p in directory.iterdir() if p.suffix in (".yaml", ".yml") and p.is_file()), key=lambda p: p.name)
    testcases = []
    for path in paths:
        tc = _parse_testcase(path, networks)
        if any(t.name == tc.name for t in testcases):
            raise ConfigError(f"{path}: duplicate test case name {tc.name!r}")
        testcases.append(tc)
        log.debug("Loaded test case %s: %d listener(s), %d probe(s), %d scan(s)", tc.name, len(tc.listeners),
                  len(tc.probes), len(tc.scans))
    log.info("Loaded %d test case(s) from %s", len(testcases), directory)
    return testcases


TESTCASE_SUFFIXES = (".yaml", ".yml")


def _resolve_testcase_entry(entry: str, directory: Path) -> Path:
    """Find the file of one --tests entry.

    An entry containing a '/' is a path to a test case file (absolute, or
    relative to the current directory), which may be anywhere.  Any other
    entry is a test case name, looked up in the test case directory: NAME
    finds NAME.yaml or NAME.yml, and NAME.yaml / NAME.yml finds that file.
    """
    if "/" in entry:
        path = Path(entry).expanduser()
        if not path.is_file():
            raise ConfigError(f"--tests: test case file {entry} does not exist")
        return path
    if Path(entry).suffix in TESTCASE_SUFFIXES:
        candidates = [directory / entry]
    else:
        candidates = [directory / (entry + suffix) for suffix in TESTCASE_SUFFIXES]
    for path in candidates:
        if path.is_file():
            return path
    tried = ", ".join(str(p) for p in candidates)
    raise ConfigError(f"--tests: no test case {entry!r} (tried {tried}); "
                      f"to use a file outside {directory}, give its path, e.g. ./{entry}"
                      + ("" if Path(entry).suffix in TESTCASE_SUFFIXES else ".yaml"))


def select_testcases(entries: list[str], directory: Path, config: TestSuiteConfig) -> list[TestCase]:
    """Load and validate only the test cases named by --tests, sorted by name.

    entries are the comma-separated values of every --tests option.  Every
    entry is resolved and validated before any is used, so one bad entry
    stops the whole run.  The same file given twice is loaded once; two
    different files with the same name would overwrite each other on the
    device and are refused.
    """
    names = [e.strip() for value in entries for e in value.split(",")]
    names = [e for e in names if e]
    if not names:
        raise ConfigError("--tests: no test cases given")
    networks = {net.name: net for net in config.networks}
    by_name: dict[str, TestCase] = {}
    for entry in names:
        path = _resolve_testcase_entry(entry, directory)
        tc = _parse_testcase(path, networks)
        other = by_name.get(tc.name)
        if other is not None:
            if other.path.resolve() == path.resolve():
                log.debug("--tests: %s is given more than once; running it once", path)
                continue
            raise ConfigError(f"--tests: {other.path} and {path} are both named {tc.name!r}; test cases "
                              "are stored on the device by name, so their names must differ")
        by_name[tc.name] = tc
        log.info("Selected test case %s from %s", tc.name, path)
        log.debug("Loaded test case %s: %d listener(s), %d probe(s), %d scan(s)", tc.name, len(tc.listeners),
                  len(tc.probes), len(tc.scans))
    testcases = sorted(by_name.values(), key=lambda t: t.name)
    log.info("Selected %d test case(s) with --tests", len(testcases))
    return testcases
