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
_KNOWN_KEYS = {"host", "port", "username", "password", "preventCleanup", "netcat", "probeTimeout",
               "networks", "files", "hooks"}
_LISTENER_KEYS = {"network", "host", "protocol", "port"}
_PROBE_KEYS = {"network", "source", "destination", "protocol", "port", "expect"}
PROTOCOLS = ("tcp", "udp")
RESERVED_TESTCASE_NAME = "testcase-functions"  # testcase-functions.sh is the shared library
EXPECTATIONS = ("accept", "reject", "timeout")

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
    network: str
    protocol: str
    port: int
    host: IPAddress | None


@dataclass(frozen=True)
class Probe:
    network: str
    destination: IPAddress
    protocol: str
    port: int
    expect: str
    source: IPAddress | None = None


@dataclass(frozen=True)
class TestCase:
    name: str
    path: Path
    listeners: tuple[Listener, ...]
    probes: tuple[Probe, ...]


@dataclass(frozen=True)
class TestSuiteConfig:
    path: Path
    host: str
    port: int
    username: str
    password: str | None
    prevent_cleanup: bool
    netcat: str
    probe_timeout: int
    networks: tuple[Network, ...]
    files: tuple[FileCopy, ...]
    hooks: dict[str, tuple[str, ...]]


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
    local = _expect(raw.get("local"), dict, f"{where}.local")
    remote = _expect(raw.get("remote") or {}, dict, f"{where}.remote")
    remote_ifname = _check_ifname(remote.get("ifname", DEFAULT_REMOTE_IFNAME), f"{where}.remote.ifname")
    if remote_ifname == "lo":
        raise ConfigError(f"{where}.remote.ifname: 'lo' is reserved for the namespace's loopback interface")
    default_route = _expect(remote.get("defaultRoute", True), bool, f"{where}.remote.defaultRoute")
    return Network(
        name=name,
        local_ifname=_check_ifname(local.get("ifname"), f"{where}.local.ifname"),
        local_addresses=_parse_addresses(local.get("ipaddress"), f"{where}.local.ipaddress"),
        remote_ifname=remote_ifname,
        remote_addresses=_parse_addresses(remote.get("ipaddress"), f"{where}.remote.ipaddress"),
        default_route=default_route,
    )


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
        log.warning("Ignoring unknown configuration key testsuite.%s", key)

    host = _expect(raw.get("host"), str, "host")
    port = _expect(raw.get("port", 22), int, "port")
    password = raw.get("password")
    if password is not None:
        password = str(_expect(password, (str, int), "password"))

    networks = tuple(_parse_network(n, i) for i, n in enumerate(_expect(raw.get("networks") or [], list, "networks")))
    _check_unique(networks)

    probe_timeout = _expect(raw.get("probeTimeout", 1), int, "probeTimeout")
    if isinstance(probe_timeout, bool) or probe_timeout < 1:
        raise ConfigError("probeTimeout: must be a whole number of seconds, at least 1")

    config_dir = path.resolve().parent
    files = tuple(_parse_file(f, i, config_dir) for i, f in enumerate(_expect(raw.get("files") or [], list, "files")))

    config = TestSuiteConfig(
        path=path.resolve(),
        host=host,
        port=port,
        username=_expect(raw.get("username", "root"), str, "username"),
        password=password,
        prevent_cleanup=_expect(raw.get("preventCleanup", False), bool, "preventCleanup"),
        netcat=_expect(raw.get("netcat", "nc"), str, "netcat"),
        probe_timeout=probe_timeout,
        networks=networks,
        files=files,
        hooks=_parse_hooks(raw.get("hooks")),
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


def _parse_network_ref(value: Any, networks: dict[str, Network], where: str) -> Network:
    _expect(value, str, where)
    if value not in networks:
        raise ConfigError(f"{where}: unknown network {value!r}; configured networks are {', '.join(networks) or 'none'}")
    return networks[value]


def _warn_unknown(raw: dict, known: set[str], where: str) -> None:
    for key in sorted(set(raw) - known):
        log.warning("%s: ignoring unknown key %r", where, key)


def _parse_listener(raw: Any, networks: dict[str, Network], where: str) -> Listener:
    _expect(raw, dict, where)
    _warn_unknown(raw, _LISTENER_KEYS, where)
    net = _parse_network_ref(raw.get("network"), networks, f"{where}.network")
    host = None
    if raw.get("host") is not None:
        host = _parse_ip(raw["host"], f"{where}.host")
        if host not in {a.ip for a in net.remote_addresses}:
            raise ConfigError(
                f"{where}.host: {host} is not one of the addresses of network {net.name!r} "
                f"({', '.join(str(a.ip) for a in net.remote_addresses) or 'none'}), so nothing could bind to it"
            )
    return Listener(
        network=net.name,
        protocol=_parse_choice(raw.get("protocol"), PROTOCOLS, f"{where}.protocol"),
        port=_parse_port(raw.get("port"), f"{where}.port"),
        host=host,
    )


def _parse_probe(raw: Any, networks: dict[str, Network], where: str) -> Probe:
    _expect(raw, dict, where)
    _warn_unknown(raw, _PROBE_KEYS, where)
    net = _parse_network_ref(raw.get("network"), networks, f"{where}.network")
    source = None
    if raw.get("source") is not None:
        source = _parse_ip(raw["source"], f"{where}.source")
        if source not in {a.ip for a in net.remote_addresses}:
            raise ConfigError(
                f"{where}.source: {source} is not one of the addresses of network {net.name!r} "
                f"({', '.join(str(a.ip) for a in net.remote_addresses) or 'none'}), so no probe could be sent from it"
            )
    return Probe(
        network=net.name,
        source=source,
        destination=_parse_ip(raw.get("destination"), f"{where}.destination"),
        protocol=_parse_choice(raw.get("protocol"), PROTOCOLS, f"{where}.protocol"),
        port=_parse_port(raw.get("port"), f"{where}.port"),
        expect=_parse_choice(raw.get("expect"), EXPECTATIONS, f"{where}.expect"),
    )


def _parse_testcase(path: Path, networks: dict[str, Network]) -> TestCase:
    name = path.stem
    if not _NAME_RE.match(name):
        raise ConfigError(f"{path}: test case file names may only contain letters, digits, '_', '.' and '-'")
    if name == RESERVED_TESTCASE_NAME:
        raise ConfigError(f"{path}: the name {name!r} is reserved for the shared test case functions")
    doc = _expect(_load_yaml(path), dict, str(path))
    raw = _expect(doc.get("testcase"), dict, f"{path}: testcase")
    _warn_unknown(raw, {"listeners", "probe"}, f"{path}: testcase")
    listeners = tuple(
        _parse_listener(item, networks, f"{path}: listeners[{i}]")
        for i, item in enumerate(_expect(raw.get("listeners") or [], list, f"{path}: listeners"))
    )
    probes = tuple(
        _parse_probe(item, networks, f"{path}: probe[{i}]")
        for i, item in enumerate(_expect(raw.get("probe") or [], list, f"{path}: probe"))
    )
    if not probes:
        raise ConfigError(f"{path}: test case has no probes")
    return TestCase(name=name, path=path, listeners=listeners, probes=probes)


def load_testcases(directory: Path, config: TestSuiteConfig) -> list[TestCase]:
    """Load and validate the test case files, sorted by file name."""
    if not directory.is_dir():
        log.warning("Test case directory %s does not exist; no test cases loaded", directory)
        return []
    networks = {net.name: net for net in config.networks}
    paths = sorted((p for p in directory.iterdir() if p.suffix in (".yaml", ".yml") and p.is_file()), key=lambda p: p.name)
    testcases = []
    for path in paths:
        tc = _parse_testcase(path, networks)
        if any(t.name == tc.name for t in testcases):
            raise ConfigError(f"{path}: duplicate test case name {tc.name!r}")
        testcases.append(tc)
        log.debug("Loaded test case %s: %d listener(s), %d probe(s)", tc.name, len(tc.listeners), len(tc.probes))
    log.info("Loaded %d test case(s) from %s", len(testcases), directory)
    return testcases
