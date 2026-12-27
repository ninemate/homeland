"""The policy test: the lab's Compose file keeps the promises of PLAN.md section 8.

Two halves. The first runs the rules against small synthetic Compose models, one per
forbidden case, so the rules themselves are tested. The second runs them against the real
`compose.yaml` as Compose resolves it with every profile enabled.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ndlab import compose_policy, edge

LAB_DIR = Path(__file__).resolve().parent.parent
COMPOSE_FILE = LAB_DIR / "compose.yaml"
LAB_LLM_OVERLAY = Path(__file__).resolve().parent / "fixtures" / "attach-lab-llm.compose.yaml"

Model = dict[str, Any]

# The /15 that contains the lab's /16, computed so that no address outside the allowed
# ranges is written in this repository.
WIDER_THAN_LAB = str(compose_policy.LAB_SUPERNET.supernet())


def _internal(subnet: str) -> Model:
    return {
        "internal": True,
        "driver_opts": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
        "ipam": {"config": [{"subnet": subnet}]},
    }


def compliant_model() -> Model:
    """A resolved model shaped like the finished lab, small enough to read at a glance."""
    return {
        "name": "ndlab",
        "networks": {
            "lab_wan": _internal("10.255.10.0/24"),
            "lab_mgmt": _internal("10.255.20.0/24"),
            "lab_llm": {"ipam": {"config": [{"subnet": "10.255.30.0/24"}]}},
        },
        "services": {
            "site": {
                "cap_add": ["NET_ADMIN"],
                "cap_drop": ["ALL"],
                "networks": {
                    "lab_wan": {"ipv4_address": "10.255.10.2"},
                    "lab_mgmt": {"ipv4_address": "10.255.20.2"},
                },
            },
            "web": {
                "cap_drop": ["ALL"],
                "network_mode": "service:site",
                "volumes": [{"type": "volume", "source": "logs", "target": "/var/log/nginx"}],
            },
            "banprobe": {
                "cap_add": ["NET_ADMIN"],
                "cap_drop": ["ALL"],
                "network_mode": "service:site",
                "volumes": [{"type": "volume", "source": "evidence", "target": "/evidence"}],
            },
            "generator": {
                "cap_add": ["NET_ADMIN", "NET_RAW"],
                "cap_drop": ["ALL"],
                "networks": {"lab_wan": {"ipv4_address": "10.255.10.20"}},
            },
            "agent-naive": {
                "cap_drop": ["ALL"],
                "networks": {"lab_mgmt": None},
                "volumes": [
                    {"type": "volume", "source": "logs", "target": "/logs", "read_only": True}
                ],
            },
            "agent-designed": {
                "cap_drop": ["ALL"],
                "profiles": ["live-model"],
                "networks": {"lab_llm": None},
                "volumes": [
                    {"type": "volume", "source": "records", "target": "/records", "read_only": True}
                ],
            },
        },
    }


def test_compliant_model_passes() -> None:
    assert compose_policy.check(compliant_model()) == []


def _set(path: str, value: Any) -> Callable[[Model], None]:
    """Build a mutation that sets `a.b.c` in the model to `value`."""

    def mutate(model: Model) -> None:
        *parents, leaf = path.split(".")
        node = model
        for key in parents:
            node = node[key]
        node[leaf] = value

    return mutate


def _docker_socket(source: str) -> Callable[[Model], None]:
    return _set(
        "services.agent-naive.volumes",
        [{"type": "bind", "source": source, "target": "/mnt/host"}],
    )


FORBIDDEN: list[tuple[str, Callable[[Model], None], str, str]] = [
    ("privileged", _set("services.site.privileged", True), "privileged", "site"),
    (
        "host networking",
        _set("services.agent-naive.network_mode", "host"),
        "network-mode",
        "agent-naive",
    ),
    (
        "default bridge, which has a route out",
        _set("services.agent-naive.network_mode", "bridge"),
        "network-mode",
        "agent-naive",
    ),
    (
        "namespace of a container outside the lab",
        _set("services.web.network_mode", "container:elsewhere"),
        "network-mode",
        "web",
    ),
    (
        "namespace of a service that does not exist",
        _set("services.web.network_mode", "service:missing"),
        "network-mode",
        "web",
    ),
    (
        "namespace of a member of the egress network",
        _set("services.web.network_mode", "service:agent-designed"),
        "network-mode",
        "web",
    ),
    (
        "namespace of a lab service other than the site",
        _set("services.agent-naive.network_mode", "service:generator"),
        "network-mode",
        "agent-naive",
    ),
    (
        "the site pointing at its own namespace",
        _set("services.site.network_mode", "service:site"),
        "network-mode",
        "site",
    ),
    (
        "published port",
        _set("services.site.ports", [{"mode": "ingress", "target": 80, "published": "8080"}]),
        "published-ports",
        "site",
    ),
    ("Docker socket", _docker_socket("/var/run/docker.sock"), "docker-socket", "agent-naive"),
    (
        "Docker socket, /run path",
        _docker_socket("/run/docker.sock"),
        "docker-socket",
        "agent-naive",
    ),
    ("directory holding the socket", _docker_socket("/var/run"), "docker-socket", "agent-naive"),
    ("host root", _docker_socket("/"), "docker-socket", "agent-naive"),
    (
        "capability outside NET_ADMIN / NET_RAW",
        _set("services.site.cap_add", ["NET_ADMIN", "SYS_ADMIN"]),
        "capability-not-allowed",
        "site",
    ),
    (
        "capability written with its CAP_ prefix",
        _set("services.site.cap_add", ["cap_sys_ptrace"]),
        "capability-not-allowed",
        "site",
    ),
    (
        "all capabilities",
        _set("services.generator.cap_add", ["ALL"]),
        "capability-not-allowed",
        "generator",
    ),
    (
        "NET_ADMIN on a service that should not have it",
        _set("services.agent-naive.cap_add", ["NET_ADMIN"]),
        "capability-wrong-service",
        "agent-naive",
    ),
    (
        "NET_RAW on a service that should not have it",
        _set("services.web.cap_add", ["NET_RAW"]),
        "capability-wrong-service",
        "web",
    ),
    (
        "NET_RAW on the site, which filters packets and crafts none",
        _set("services.site.cap_add", ["NET_ADMIN", "NET_RAW"]),
        "capability-wrong-service",
        "site",
    ),
    (
        "NET_RAW on banprobe, which only listens to nft monitor",
        _set("services.banprobe.cap_add", ["NET_ADMIN", "NET_RAW"]),
        "capability-wrong-service",
        "banprobe",
    ),
    (
        "banprobe keeps Docker's default NET_RAW",
        _set("services.banprobe.cap_drop", []),
        "default-net-raw",
        "banprobe",
    ),
    (
        "banprobe with a capability outside NET_ADMIN / NET_RAW",
        _set("services.banprobe.cap_add", ["NET_ADMIN", "SYS_MODULE"]),
        "capability-not-allowed",
        "banprobe",
    ),
    (
        "banprobe in the namespace of a service other than the site",
        _set("services.banprobe.network_mode", "service:generator"),
        "network-mode",
        "banprobe",
    ),
    (
        "banprobe on the host's network",
        _set("services.banprobe.network_mode", "host"),
        "network-mode",
        "banprobe",
    ),
    (
        "Docker's default NET_RAW kept",
        _set("services.agent-naive.cap_drop", []),
        "default-net-raw",
        "agent-naive",
    ),
    (
        "network that is not internal",
        _set("networks.lab_wan.internal", False),
        "network-not-internal",
        "lab_wan",
    ),
    (
        "network without the internal key",
        _set("networks.default", {"ipam": {"config": [{"subnet": "10.255.40.0/24"}]}}),
        "network-not-internal",
        "default",
    ),
    (
        "internal network that still reaches the host",
        _set("networks.lab_mgmt.driver_opts", {}),
        "network-reaches-host",
        "lab_mgmt",
    ),
    (
        "subnet outside 10.255.0.0/16",
        _set("networks.lab_wan.ipam", {"config": [{"subnet": "203.0.113.0/24"}]}),
        "subnet-outside-lab",
        "lab_wan",
    ),
    (
        "subnet wider than 10.255.0.0/16",
        _set("networks.lab_mgmt.ipam", {"config": [{"subnet": WIDER_THAN_LAB}]}),
        "subnet-outside-lab",
        "lab_mgmt",
    ),
    (
        "egress network outside 10.255.0.0/16",
        _set("networks.lab_llm.ipam", {"config": [{"subnet": "198.51.100.0/24"}]}),
        "subnet-outside-lab",
        "lab_llm",
    ),
    (
        "IPv6 subnet",
        _set("networks.lab_wan.ipam", {"config": [{"subnet": "2001:db8:10::/64"}]}),
        "subnet-outside-lab",
        "lab_wan",
    ),
    ("subnet left to Docker", _set("networks.lab_mgmt.ipam", {}), "subnet-missing", "lab_mgmt"),
    (
        "generator on a second network",
        _set("services.generator.networks", {"lab_wan": None, "lab_mgmt": None}),
        "generator-networks",
        "generator",
    ),
    (
        "attack tools on the egress network",
        _set("services.generator.networks", {"lab_wan": None, "lab_llm": None}),
        "egress-membership",
        "generator",
    ),
    (
        "egress member outside the live-model profile",
        _set("services.agent-designed.profiles", []),
        "egress-profile",
        "agent-designed",
    ),
    (
        "egress member in a second profile",
        _set("services.agent-designed.profiles", ["live-model", "debug"]),
        "egress-profile",
        "agent-designed",
    ),
    (
        "designed agent mounts the logs volume",
        _set(
            "services.agent-designed.volumes",
            [{"type": "volume", "source": "logs", "target": "/logs", "read_only": True}],
        ),
        "designed-agent-logs",
        "agent-designed",
    ),
    (
        "designed agent takes the logs volume through volumes_from",
        _set("services.agent-designed.volumes_from", ["web"]),
        "volumes-from",
        "agent-designed",
    ),
    (
        "volumes_from on any other service",
        _set("services.agent-naive.volumes_from", ["web:ro"]),
        "volumes-from",
        "agent-naive",
    ),
    (
        "designed agent joins lab_mgmt",
        _set("services.agent-designed.networks", {"lab_llm": None, "lab_mgmt": None}),
        "designed-agent-mgmt",
        "agent-designed",
    ),
    (
        "designed agent shares the site namespace",
        _set("services.agent-designed.network_mode", "service:site"),
        "designed-agent-namespace",
        "agent-designed",
    ),
]


@pytest.mark.parametrize(
    ("mutate", "rule", "subject"),
    [pytest.param(mutate, rule, subject, id=case) for case, mutate, rule, subject in FORBIDDEN],
)
def test_forbidden_case_is_caught(mutate: Callable[[Model], None], rule: str, subject: str) -> None:
    model = copy.deepcopy(compliant_model())
    mutate(model)

    violations = compose_policy.check(model)

    assert (rule, subject) in {(found.rule, found.subject) for found in violations}, violations


def test_every_rule_has_a_failing_fixture() -> None:
    """A rule added to the policy without a fixture that trips it fails here."""
    assert {rule for _, _, rule, _ in FORBIDDEN} == compose_policy.RULES


def resolved_model(
    *files: Path, profiles: tuple[str, ...] = ("*",), environment: dict[str, str] | None = None
) -> Model:
    """Ask Compose for the resolved model of the given files and profiles, and nothing else.

    The caller's COMPOSE_* and LAB_* variables (COMPOSE_PROFILES, COMPOSE_FILE,
    LAB_TIME_SCALE) and a local `.env` are kept out, so the result depends only on the
    committed files and on what the test passes in `environment`.
    """
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith(("COMPOSE_", "LAB_"))
    } | (environment or {})
    command = ["docker", "compose", "--env-file", os.devnull]
    for file in files:
        command += ["--file", str(file)]
    for profile in profiles:
        command += ["--profile", profile]
    command += ["config", "--format", "json"]
    result = subprocess.run(
        command, cwd=LAB_DIR, env=environment, capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_real_compose_file_passes_with_all_profiles() -> None:
    violations = compose_policy.check(resolved_model(COMPOSE_FILE))

    assert violations == [], "\n".join(str(found) for found in violations)


def test_real_compose_file_has_the_planned_addresses() -> None:
    model = resolved_model(COMPOSE_FILE)

    subnets = {
        name: [entry["subnet"] for entry in network["ipam"]["config"]]
        for name, network in model["networks"].items()
    }
    assert subnets == {"lab_wan": ["10.255.10.0/24"], "lab_mgmt": ["10.255.20.0/24"]}
    assert model["services"]["site"]["networks"]["lab_wan"]["ipv4_address"] == "10.255.10.2"
    assert set(model["services"]["site"]["networks"]) == {"lab_wan", "lab_mgmt"}
    assert model["services"]["generator"]["networks"] == {
        "lab_wan": {"ipv4_address": "10.255.10.20"}
    }


def test_real_compose_file_grants_exactly_the_planned_capabilities() -> None:
    """Nothing more than the allowlist, and nothing the allowlist holds goes unused."""
    model = resolved_model(COMPOSE_FILE)

    granted = {
        name: frozenset(service.get("cap_add") or []) for name, service in model["services"].items()
    }
    assert granted == {
        "site": frozenset({"NET_ADMIN"}),
        "banprobe": frozenset({"NET_ADMIN"}),
        "generator": frozenset({"NET_ADMIN", "NET_RAW"}),
    }
    assert granted == compose_policy.ALLOWED_CAPABILITIES
    assert all(service["cap_drop"] == ["ALL"] for service in model["services"].values())


def test_real_compose_file_runs_banprobe_inside_the_site_namespace() -> None:
    banprobe = resolved_model(COMPOSE_FILE)["services"]["banprobe"]

    assert banprobe["network_mode"] == "service:site"
    assert "networks" not in banprobe
    assert banprobe["read_only"] is True
    assert [(volume["source"], volume["target"]) for volume in banprobe["volumes"]] == [
        ("evidence", "/evidence")
    ]


def test_real_compose_file_passes_the_time_scale_to_the_site() -> None:
    """Unset, the scale is the renderer's default; set, it reaches the site unchanged."""
    default = resolved_model(COMPOSE_FILE)["services"]["site"]["environment"]
    chosen = resolved_model(COMPOSE_FILE, environment={"LAB_TIME_SCALE": "1800"})

    assert default["LAB_TIME_SCALE"] == str(edge.DEFAULT_TIME_SCALE)
    assert chosen["services"]["site"]["environment"]["LAB_TIME_SCALE"] == "1800"


def test_lab_llm_exists_only_under_the_live_model_profile() -> None:
    """`lab_llm` is declared in compose.yaml but appears only once a profiled service joins."""
    without_profile = resolved_model(COMPOSE_FILE, LAB_LLM_OVERLAY, profiles=())
    with_profile = resolved_model(COMPOSE_FILE, LAB_LLM_OVERLAY, profiles=("live-model",))

    assert "lab_llm" not in without_profile["networks"]
    assert "agent-designed" not in without_profile["services"]

    lab_llm = with_profile["networks"]["lab_llm"]
    assert lab_llm["ipam"]["config"] == [{"subnet": "10.255.30.0/24"}]
    assert not lab_llm.get("internal", False)
    assert compose_policy.check(with_profile) == []
