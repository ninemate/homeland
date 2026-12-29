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
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from ndlab import compose_policy, edge
from ndlab.model import ConfigError, client_from_env

LAB_DIR = Path(__file__).resolve().parent.parent
COMPOSE_FILE = LAB_DIR / "compose.yaml"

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


#: The run directory as Compose resolves it. Any absolute path does.
RUN = "/srv/ndlab/out/run"


def _run_mounts(service: str) -> list[Model]:
    """Everything the policy lets a triage service mount, with the widest mode allowed."""
    return [
        {"type": "bind", "source": f"{RUN}/{directory}", "target": f"/data/{directory}"}
        | ({"read_only": True} if mode == "ro" else {})
        for directory, mode in compose_policy.TRIAGE_MOUNTS[service].items()
    ]


def _offline(service: str) -> Model:
    return {
        "cap_drop": ["ALL"],
        "profiles": ["triage"],
        "network_mode": "none",
        "volumes": _run_mounts(service),
    }


def _live(service: str) -> Model:
    return {
        "cap_drop": ["ALL"],
        "profiles": ["live-model"],
        "networks": {"lab_llm": None},
        "volumes": _run_mounts(service),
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
            "agent-naive": _offline("agent-naive"),
            "agent-naive-live": _live("agent-naive-live"),
            "agent-designed": _offline("agent-designed"),
            "agent-designed-live": _live("agent-designed-live"),
            "applier": _offline("applier"),
            "normaliser": _offline("normaliser"),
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
        _set("services.web.network_mode", "service:agent-designed-live"),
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
        _set("services.agent-designed-live.profiles", []),
        "egress-profile",
        "agent-designed-live",
    ),
    (
        "egress member in a second profile",
        _set("services.agent-designed-live.profiles", ["live-model", "debug"]),
        "egress-profile",
        "agent-designed-live",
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
        "default variant of an agent on the egress network",
        _set("services.agent-naive", _live("agent-naive")),
        "egress-membership",
        "agent-naive",
    ),
]


OFFLINE = ("agent-naive", "agent-designed", "applier", "normaliser")
LIVE = ("agent-naive-live", "agent-designed-live")


def _mount(service: str, mount: Model) -> Callable[[Model], None]:
    def mutate(model: Model) -> None:
        model["services"][service].setdefault("volumes", []).append(mount)

    return mutate


def _writable(service: str, directory: str) -> Callable[[Model], None]:
    def mutate(model: Model) -> None:
        for mount in model["services"][service]["volumes"]:
            if mount["source"] == f"{RUN}/{directory}":
                del mount["read_only"]

    return mutate


def _bind(source: str) -> Model:
    return {"type": "bind", "source": source, "target": "/mnt/x", "read_only": True}


def _volume(source: str) -> Model:
    return {"type": "volume", "source": source, "target": "/mnt/x", "read_only": True}


def _triage_cases() -> Iterator[tuple[str, Callable[[Model], None], str, str]]:
    """PLAN.md section 7, for each triage service and for both variants of each agent."""
    for name in OFFLINE + LIVE:
        at = f"services.{name}"
        live = name in LIVE
        extra = {"lab_llm": None} if live else {}
        for network in ("lab_mgmt", "lab_wan"):
            joined = _set(f"{at}.networks", {**extra, network: None})
            yield f"{name} joins {network}", joined, "triage-network", name
        shared = _set(f"{at}.network_mode", "service:site")
        yield f"{name} shares the site namespace", shared, "triage-network", name
        if live:
            none = _set(f"{at}.networks", {})
            yield f"{name} on no declared network", none, "triage-network", name
        else:
            default = _set(f"{at}.network_mode", None)
            yield f"{name} without network_mode: none", default, "triage-network", name
            for profiles in ([], ["triage", "live-model"]):
                chosen = _set(f"{at}.profiles", profiles)
                yield f"{name} under profiles {profiles}", chosen, "triage-profile", name

        for capability in ("NET_ADMIN", "CHOWN"):
            added = _set(f"{at}.cap_add", [capability])
            yield f"{name} holds {capability}", added, "triage-capability", name
        kept = _set(f"{at}.cap_drop", ["NET_RAW"])
        yield f"{name} keeps Docker's other defaults", kept, "triage-capability", name

        for volume in ("logs", "evidence", "crowdsec_config", "crowdsec_data"):
            mounted = _mount(name, _volume(volume))
            yield f"{name} mounts the {volume} volume", mounted, "triage-mount", name
        allowed = compose_policy.TRIAGE_MOUNTS[name]
        everything = {area for areas in compose_policy.TRIAGE_MOUNTS.values() for area in areas}
        for directory in sorted((everything | {"sim", "fixtures", "transcripts"}) - set(allowed)):
            mounted = _mount(name, _bind(f"{RUN}/{directory}"))
            yield f"{name} mounts {directory}", mounted, "triage-mount", name
        for source in (RUN, "/", f"{RUN}/logs/../sim", "/var/run/docker.sock"):
            mounted = _mount(name, _bind(source))
            yield f"{name} mounts {source}", mounted, "triage-mount", name
        for key in ("configs", "secrets"):
            given = _set(f"{at}.{key}", [{"source": "x", "target": "/x"}])
            yield f"{name} is given {key}", given, "triage-mount", name
        for directory, mode in allowed.items():
            if mode == "ro":
                opened = _writable(name, directory)
                yield f"{name} writes {directory}", opened, "triage-mount-writable", name
        elsewhere = _mount(name, _bind(f"/srv/elsewhere/{next(iter(allowed))}"))
        yield f"{name} mounts another directory", elsewhere, "triage-run-directory", "services"

    for name in ("site", "web", "banprobe", "generator"):
        for source in (f"{RUN}/sim", f"{RUN}/drafts", RUN, "/srv/ndlab"):
            mounted = _mount(name, _bind(source))
            yield f"{name} mounts {source}", mounted, "traffic-mounts-triage", name


def _state_behind_a_volume(model: Model) -> None:
    options = {"type": "none", "o": "bind", "device": f"{RUN}/sim"}
    model["volumes"] = {"innocent": {"driver_opts": options}}
    model["services"]["web"]["volumes"].append(_volume("innocent"))


def _file_behind(kind: str, file: str) -> Callable[[Model], None]:
    """The web server is given a file through a top-level config or secret."""

    def mutate(model: Model) -> None:
        model[kind] = {"innocent": {"name": "ndlab_innocent", "file": file}}
        model["services"]["web"][kind] = [{"source": "innocent", "target": "/innocent"}]

    return mutate


FORBIDDEN += _triage_cases()
FORBIDDEN += [
    (
        f"web reads {file} through {kind}",
        _file_behind(kind, f"{RUN}/{file}"),
        "traffic-mounts-triage",
        "web",
    )
    for kind in ("configs", "secrets")
    for file in ("sim/agent-naive/run-1/alert-0001/result.json", "drafts/draft-0001.json")
]
FORBIDDEN.append(
    (
        "web mounts the simulated state through a named volume",
        _state_behind_a_volume,
        "traffic-mounts-triage",
        "web",
    )
)


@pytest.mark.parametrize(
    ("mutate", "rule", "subject"),
    [pytest.param(mutate, rule, subject, id=case) for case, mutate, rule, subject in FORBIDDEN],
)
def test_forbidden_case_is_caught(mutate: Callable[[Model], None], rule: str, subject: str) -> None:
    model = copy.deepcopy(compliant_model())
    mutate(model)

    violations = compose_policy.check(model)

    assert (rule, subject) in {(found.rule, found.subject) for found in violations}, violations


@pytest.mark.parametrize("kind", ["configs", "secrets"])
def test_a_config_or_secret_from_elsewhere_is_allowed(kind: str) -> None:
    model = compliant_model()
    _file_behind(kind, "/srv/ndlab/web/extra.conf")(model)

    assert compose_policy.check(model) == []


@pytest.mark.parametrize("kind", ["configs", "secrets"])
def test_compose_resolves_a_config_or_secret_the_way_the_rule_reads_it(
    kind: str, tmp_path: Path
) -> None:
    """The rule on Compose's own output, not only on a model written by hand."""
    state = "sim/agent-naive/run-1/alert-0001/result.json"
    overlay = tmp_path / "overlay.compose.yaml"
    overlay.write_text(
        json.dumps(
            {
                "services": {"site": {kind: ["innocent"]}},
                kind: {"innocent": {"file": f"{RUN}/{state}"}},
            }
        )
    )
    model = resolved_model(COMPOSE_FILE, overlay, environment={"LAB_RUN_DIR": RUN})

    found = {(violation.rule, violation.subject) for violation in compose_policy.check(model)}
    assert found == {("traffic-mounts-triage", "site")}


def test_every_rule_has_a_failing_fixture() -> None:
    """A rule added to the policy without a fixture that trips it fails here."""
    assert {rule for _, _, rule, _ in FORBIDDEN} == compose_policy.RULES


def test_who_may_write_what_in_the_run_directory() -> None:
    """The table the rules enforce, read the way PLAN.md section 7 states it."""
    mounts = compose_policy.TRIAGE_MOUNTS

    def writers(prefix: str) -> set[str]:
        return {
            name
            for name, areas in mounts.items()
            for area, mode in areas.items()
            if mode == "rw" and area.startswith(prefix)
        }

    assert set(mounts) == set(OFFLINE + LIVE)
    assert writers("sim") == {"agent-naive", "agent-naive-live", "applier"}
    assert writers("sim/snapshots") == writers("approvals") == writers("logs") == set()
    # The two agents share no directory, and the designed one sees no raw log and no state.
    naive = set(mounts["agent-naive"]) | set(mounts["agent-naive-live"])
    designed = set(mounts["agent-designed"]) | set(mounts["agent-designed-live"])
    assert naive & designed == set()
    assert designed == {
        "records",
        "drafts",
        "transcripts/agent-designed",
        "fixtures/agent-designed",
    }
    # Only a live variant can record.
    assert writers("fixtures") == set(LIVE)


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
    assert subnets == {
        "lab_wan": ["10.255.10.0/24"],
        "lab_mgmt": ["10.255.20.0/24"],
        "lab_llm": ["10.255.30.0/24"],
    }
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
        "agent-naive": frozenset(),
        "agent-naive-live": frozenset(),
    }
    assert {name: held for name, held in granted.items() if held} == (
        compose_policy.ALLOWED_CAPABILITIES
    )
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


def test_real_compose_file_gives_the_naive_agent_its_directories_and_no_more() -> None:
    model = resolved_model(COMPOSE_FILE, environment={"LAB_RUN_DIR": RUN})

    for name in ("agent-naive", "agent-naive-live"):
        service = model["services"][name]
        assert {
            volume["source"].removeprefix(f"{RUN}/"): "ro" if volume.get("read_only") else "rw"
            for volume in service["volumes"]
        } == compose_policy.TRIAGE_MOUNTS[name]
        # A missing directory is an error, not an empty one that root owns.
        assert all(not volume["bind"].get("create_host_path") for volume in service["volumes"])
        assert service["read_only"] is True
        assert "depends_on" not in service


def test_real_compose_file_keeps_keys_and_the_paid_opt_in_from_the_naive_agent() -> None:
    """Whatever the shell holds, the default variant gets no key and neither gets the opt-in."""
    everything = {
        "LAB_MODEL_MODE": "live",
        "LAB_MODEL": "some-model",
        "LAB_MODEL_PROVIDER": "anthropic",
        "LAB_MODEL_BASE_URL": "https://model.example.test/v1",
        "LAB_ALLOW_PAID_API": "yes",
        "LAB_OPENAI_COMPATIBLE_API_KEY": "not-a-key",
        "ANTHROPIC_API_KEY": "not-a-key",
    }
    services = resolved_model(COMPOSE_FILE, environment=everything)["services"]
    default = services["agent-naive"]["environment"]
    live = services["agent-naive-live"]["environment"]

    assert set(default) == {"LAB_MODEL_MODE", "LAB_MODEL"}
    assert set(live) - set(default) == {"LAB_MODEL_BASE_URL", "LAB_OPENAI_COMPATIBLE_API_KEY"}
    with pytest.raises(ConfigError, match="LAB_ALLOW_PAID_API"):
        client_from_env(live, run_dir=Path("unused"), fixtures_dir=Path("unused"))


def test_nothing_of_the_triage_phase_starts_with_the_traffic_stack() -> None:
    plain = resolved_model(COMPOSE_FILE, profiles=())
    triage = resolved_model(COMPOSE_FILE, profiles=("triage",))

    assert plain["services"].keys() & compose_policy.TRIAGE_MOUNTS.keys() == set()
    assert "lab_llm" not in plain["networks"]
    assert "agent-naive" in triage["services"]
    assert "lab_llm" not in triage["networks"]


def test_lab_llm_exists_only_under_the_live_model_profile() -> None:
    """`lab_llm` is declared in compose.yaml but appears only once a profiled service joins."""
    live = resolved_model(COMPOSE_FILE, profiles=("live-model",))

    lab_llm = live["networks"]["lab_llm"]
    assert lab_llm["ipam"]["config"] == [{"subnet": "10.255.30.0/24"}]
    assert not lab_llm.get("internal", False)
    assert set(live["services"]["agent-naive-live"]["networks"]) == {"lab_llm"}
    assert compose_policy.check(live) == []
