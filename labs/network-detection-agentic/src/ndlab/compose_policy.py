"""Guardrails for the lab's Compose file.

`check` takes the model printed by `docker compose --profile '*' config --format json`
and returns every rule the model breaks. The rules keep the promises of PLAN.md section 8:
attack traffic has no path out, nothing touches the Docker host, and nothing that runs a model
or acts on its output can reach the running stack, its volumes or its local API.

The functions work on the resolved model, not on the YAML source, so anchors, `extends`,
overrides and profiles are already applied when the rules run.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

#: Every lab subnet lies inside this range (docs/conventions/synthetic-data.md).
LAB_SUPERNET = ipaddress.ip_network("10.255.0.0/16")

#: The only network that may have a route out, and the profile that brings it up.
EGRESS_NETWORK = "lab_llm"
EGRESS_PROFILE = "live-model"
#: The only services that may join it: the live variants of the agents, which carry no attack
#: tools.
EGRESS_SERVICES = frozenset({"agent-naive-live", "agent-designed-live"})

#: Capabilities that may be added at all, and which service may add which. A service that
#: is not listed gets none. Later steps extend the map in the pull request that needs it.
GRANTABLE_CAPABILITIES = frozenset({"NET_ADMIN", "NET_RAW"})
ALLOWED_CAPABILITIES: dict[str, frozenset[str]] = {
    # Routes and the edge ruleset in its own network namespace.
    "site": frozenset({"NET_ADMIN"}),
    # `nft monitor` in the site's namespace: the kernel serves no nftables netlink request
    # and delivers no event without NET_ADMIN. It opens no raw socket.
    "banprobe": frozenset({"NET_ADMIN"}),
    # The dummy interface with the "internet" identities, and scapy's packet sockets for
    # crafted and spoofed packets.
    "generator": frozenset({"NET_ADMIN", "NET_RAW"}),
}

#: The one service whose network namespace others may share (`network_mode: service:site`):
#: the protected host, which is on the internal networks only.
NAMESPACE_OWNER = "site"

#: The traffic generator may sit on this network and no other.
GENERATOR_SERVICE = "generator"
GENERATOR_NETWORK = "lab_wan"

#: The profile of the triage services that need no network. They run one by one, after the
#: traffic stack is down, so a plain `docker compose up` must not start them.
TRIAGE_PROFILE = "triage"

_NAIVE_MOUNTS = {
    "logs": "ro",
    "sim/snapshots": "ro",
    "sim/agent-naive": "rw",
    "transcripts/agent-naive": "rw",
    "fixtures/agent-naive": "ro",
}
_DESIGNED_MOUNTS = {
    "records": "ro",
    "drafts": "rw",
    "transcripts/agent-designed": "rw",
    "fixtures/agent-designed": "ro",
}

#: The triage services of PLAN.md section 5 and everything each may mount: directories of one
#: run directory on the machine running Docker, bind-mounted, and "rw" only where it says so.
#: A mount that is not listed is refused, which covers the volumes of the running stack, the
#: other agent's directories and the Docker socket alike. The live variants differ in one
#: thing: `record` writes the fixtures that `replay` reads.
TRIAGE_MOUNTS: dict[str, dict[str, str]] = {
    "agent-naive": _NAIVE_MOUNTS,
    "agent-naive-live": _NAIVE_MOUNTS | {"fixtures/agent-naive": "rw"},
    "agent-designed": _DESIGNED_MOUNTS,
    "agent-designed-live": _DESIGNED_MOUNTS | {"fixtures/agent-designed": "rw"},
    "applier": {
        "drafts": "ro",
        "approvals": "ro",
        "sim/snapshots": "ro",
        "sim/applier": "rw",
    },
    "normaliser": {
        "logs": "ro",
        "alerts": "ro",
        "sim/snapshots": "ro",
        "records": "rw",
    },
}

#: Every rule `check` can report. The tests hold one failing fixture per rule.
RULES = frozenset(
    {
        "privileged",
        "network-mode",
        "published-ports",
        "docker-socket",
        "volumes-from",
        "capability-not-allowed",
        "capability-wrong-service",
        "default-net-raw",
        "network-not-internal",
        "network-reaches-host",
        "subnet-missing",
        "subnet-outside-lab",
        "egress-membership",
        "egress-profile",
        "generator-networks",
        "triage-network",
        "triage-profile",
        "triage-capability",
        "triage-mount",
        "triage-mount-writable",
        "triage-run-directory",
        "traffic-mounts-triage",
    }
)

_GATEWAY_MODE_OPTION = "com.docker.network.bridge.gateway_mode_ipv4"
_SOCKET_NAMES = frozenset({"docker.sock", "containerd.sock", "podman.sock"})
_SOCKET_PATHS = (
    PurePosixPath("/var/run/docker.sock"),
    PurePosixPath("/run/docker.sock"),
)


@dataclass(frozen=True)
class Violation:
    """One broken rule: which rule, on which service or network, and why."""

    rule: str
    subject: str
    message: str

    def __post_init__(self) -> None:
        if self.rule not in RULES:
            raise ValueError(f"unknown rule {self.rule!r}")

    def __str__(self) -> str:
        return f"{self.rule} [{self.subject}]: {self.message}"


def check(config: dict[str, Any]) -> list[Violation]:
    """Return every policy violation in a resolved Compose model."""
    services: dict[str, Any] = config.get("services") or {}
    networks: dict[str, Any] = config.get("networks") or {}
    violations: list[Violation] = []
    for name, network in sorted(networks.items()):
        violations += _check_network(name, network or {})
    for name, service in sorted(services.items()):
        violations += _check_service(name, service or {}, services)
    violations += _check_triage(services, config)
    return violations


def _check_network(name: str, network: dict[str, Any]) -> list[Violation]:
    found: list[Violation] = []

    if name != EGRESS_NETWORK:
        if network.get("internal") is not True:
            found.append(Violation("network-not-internal", name, "must set internal: true"))
        elif (network.get("driver_opts") or {}).get(_GATEWAY_MODE_OPTION) != "isolated":
            found.append(
                Violation(
                    "network-reaches-host",
                    name,
                    f"must set driver_opts {_GATEWAY_MODE_OPTION}: isolated; without it the "
                    "bridge keeps a host-side address that containers can reach",
                )
            )

    subnets = [
        entry.get("subnet")
        for entry in ((network.get("ipam") or {}).get("config") or [])
        if entry.get("subnet")
    ]
    if not subnets:
        found.append(
            Violation("subnet-missing", name, "must declare its subnet; Docker would pick one")
        )
    for subnet in subnets:
        if not _inside_lab(subnet):
            found.append(
                Violation("subnet-outside-lab", name, f"{subnet} is not inside {LAB_SUPERNET}")
            )
    return found


def _inside_lab(subnet: str) -> bool:
    try:
        parsed = ipaddress.ip_network(subnet, strict=True)
    except ValueError:
        return False
    return parsed.version == LAB_SUPERNET.version and parsed.subnet_of(LAB_SUPERNET)


def _check_service(name: str, service: dict[str, Any], services: dict[str, Any]) -> list[Violation]:
    found: list[Violation] = []
    joined = set(service.get("networks") or {})
    network_mode = service.get("network_mode")
    volumes = service.get("volumes") or []

    if service.get("privileged"):
        found.append(Violation("privileged", name, "privileged containers are not allowed"))

    # Only two modes keep a service inside the lab's networks: no network at all, or the
    # namespace of the site. "host" reaches the machine running Docker, and "bridge" or
    # "container:" would put the service on a network this policy never sees. Sharing with
    # any other service is refused as well: the rules below read a service's own networks,
    # so a namespace borrowed from a member of lab_llm would be a route out they cannot see.
    if network_mode not in (None, "none") and not _shares_site_namespace(
        name, network_mode, services
    ):
        found.append(
            Violation(
                "network-mode",
                name,
                f"network_mode {network_mode!r} is not allowed; use networks, 'none' or "
                f"'service:{NAMESPACE_OWNER}'",
            )
        )

    if service.get("ports"):
        found.append(Violation("published-ports", name, "must not publish ports to the host"))

    for volume in volumes:
        if _exposes_container_runtime(volume):
            found.append(
                Violation(
                    "docker-socket",
                    name,
                    f"mount of {volume.get('source')!r} exposes the container runtime socket",
                )
            )

    # Compose keeps volumes_from as its own key, so the mounts it brings in would not show
    # up under "volumes", where the rules look.
    if service.get("volumes_from"):
        found.append(
            Violation(
                "volumes-from",
                name,
                "volumes_from is not allowed; list each mount under volumes",
            )
        )

    found += _check_capabilities(name, service)

    if EGRESS_NETWORK in joined:
        if name not in EGRESS_SERVICES:
            found.append(
                Violation(
                    "egress-membership",
                    name,
                    f"only {', '.join(sorted(EGRESS_SERVICES))} may join {EGRESS_NETWORK}",
                )
            )
        if service.get("profiles") != [EGRESS_PROFILE]:
            found.append(
                Violation(
                    "egress-profile",
                    name,
                    f"a member of {EGRESS_NETWORK} must be declared under the profile "
                    f"{EGRESS_PROFILE!r} and no other",
                )
            )

    if name == GENERATOR_SERVICE and (network_mode is not None or joined != {GENERATOR_NETWORK}):
        found.append(
            Violation(
                "generator-networks",
                name,
                f"must be attached to {GENERATOR_NETWORK} and nothing else",
            )
        )
    return found


def _shares_site_namespace(name: str, network_mode: str, services: dict[str, Any]) -> bool:
    return (
        network_mode == f"service:{NAMESPACE_OWNER}"
        and name != NAMESPACE_OWNER
        and NAMESPACE_OWNER in services
    )


def _exposes_container_runtime(volume: dict[str, Any]) -> bool:
    for key in ("source", "target"):
        value = volume.get(key)
        if not isinstance(value, str) or not value.startswith("/"):
            continue
        path = PurePosixPath(value)
        if path.name in _SOCKET_NAMES:
            return True
        # A bind mount of a parent directory ("/var/run", "/") exposes the socket as well.
        if key == "source" and any(path == sock or path in sock.parents for sock in _SOCKET_PATHS):
            return True
    return False


def _check_capabilities(name: str, service: dict[str, Any]) -> list[Violation]:
    found: list[Violation] = []
    allowed = ALLOWED_CAPABILITIES.get(name, frozenset())
    added = {_capability(item) for item in service.get("cap_add") or []}
    dropped = {_capability(item) for item in service.get("cap_drop") or []}

    for capability in sorted(added - GRANTABLE_CAPABILITIES):
        found.append(
            Violation(
                "capability-not-allowed",
                name,
                f"{capability} may not be added; only "
                f"{', '.join(sorted(GRANTABLE_CAPABILITIES))} are grantable",
            )
        )
    for capability in sorted((added & GRANTABLE_CAPABILITIES) - allowed):
        found.append(
            Violation(
                "capability-wrong-service",
                name,
                f"{capability} is not allowed on this service",
            )
        )
    # Docker's default capability set contains NET_RAW, so "cap_add" alone does not show
    # who can open raw sockets: a service has to drop it unless it is allowed to hold it.
    if "NET_RAW" not in allowed and not dropped & {"ALL", "NET_RAW"}:
        found.append(
            Violation(
                "default-net-raw",
                name,
                "keeps Docker's default NET_RAW; add cap_drop: [ALL] (or NET_RAW)",
            )
        )
    return found


def _capability(value: str) -> str:
    return str(value).upper().removeprefix("CAP_")


def _check_triage(services: dict[str, Any], config: dict[str, Any]) -> list[Violation]:
    """PLAN.md section 7: what the agents, the applier and the normaliser may reach."""
    found: list[Violation] = []
    run_directories: set[PurePosixPath] = set()
    for name in sorted(TRIAGE_MOUNTS.keys() & services.keys()):
        service = services[name] or {}
        found += _check_triage_isolation(name, service)
        for volume in service.get("volumes") or []:
            directory = _triage_directory(name, volume)
            if directory is None:
                found.append(
                    Violation(
                        "triage-mount",
                        name,
                        f"must not mount {volume.get('source')!r}; it may bind-mount only "
                        f"{', '.join(TRIAGE_MOUNTS[name])} of the run directory",
                    )
                )
                continue
            source = PurePosixPath(volume["source"])
            run_directories.add(source.parents[len(PurePosixPath(directory).parts) - 1])
            if TRIAGE_MOUNTS[name][directory] == "ro" and volume.get("read_only") is not True:
                found.append(
                    Violation("triage-mount-writable", name, f"must mount {directory} read-only")
                )
        for key in ("configs", "secrets"):
            if service.get(key):
                found.append(Violation("triage-mount", name, f"must not be given {key}"))

    if len(run_directories) > 1:
        # Otherwise "logs" could be the logs directory of anything.
        listed = ", ".join(sorted(map(str, run_directories)))
        found.append(
            Violation("triage-run-directory", "services", f"more than one run directory: {listed}")
        )
    for name in sorted(services.keys() - TRIAGE_MOUNTS.keys()):
        for path in _host_paths(services[name] or {}, config):
            if any(
                path == run or path in run.parents or run in path.parents for run in run_directories
            ):
                found.append(
                    Violation(
                        "traffic-mounts-triage",
                        name,
                        f"mounts {path}, which belongs to the triage phase",
                    )
                )
    return found


def _check_triage_isolation(name: str, service: dict[str, Any]) -> list[Violation]:
    found: list[Violation] = []
    joined = set(service.get("networks") or {})
    mode = service.get("network_mode")
    if name in EGRESS_SERVICES:
        if mode is not None or joined != {EGRESS_NETWORK}:
            found.append(
                Violation("triage-network", name, f"must be on {EGRESS_NETWORK} and nothing else")
            )
    else:
        if mode != "none" or joined:
            found.append(Violation("triage-network", name, "must set network_mode: none"))
        if service.get("profiles") != [TRIAGE_PROFILE]:
            found.append(
                Violation(
                    "triage-profile",
                    name,
                    f"must be declared under the profile {TRIAGE_PROFILE!r} and no other",
                )
            )
    dropped = {_capability(item) for item in service.get("cap_drop") or []}
    if service.get("cap_add") or "ALL" not in dropped:
        found.append(
            Violation("triage-capability", name, "must drop ALL capabilities and add none")
        )
    return found


def _triage_directory(name: str, volume: dict[str, Any]) -> str | None:
    """Which of the service's allowed directories a mount is, by the end of its path."""
    source = volume.get("source")
    if volume.get("type") != "bind" or not isinstance(source, str) or ".." in source.split("/"):
        return None
    return next((area for area in TRIAGE_MOUNTS[name] if source.endswith(f"/{area}")), None)


def _host_paths(service: dict[str, Any], config: dict[str, Any]) -> Iterator[PurePosixPath]:
    """Every host path a service can read: bind mounts, named volumes that are really binds,
    and the files behind configs and secrets, which Compose mounts into the container too.
    """
    sources: list[Any] = []
    for volume in service.get("volumes") or []:
        source = volume.get("source")
        if volume.get("type") == "volume":
            declared = (config.get("volumes") or {}).get(source) or {}
            source = (declared.get("driver_opts") or {}).get("device")
        sources.append(source)
    for kind in ("configs", "secrets"):
        for reference in service.get(kind) or []:
            declared = (config.get(kind) or {}).get(reference.get("source")) or {}
            sources.append(declared.get("file"))
    for source in sources:
        if isinstance(source, str) and source.startswith("/"):
            yield PurePosixPath(source)
