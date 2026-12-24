"""The edge ruleset renderer: time scaling, the allowlist, and the shape of the ruleset.

The durations the case study names are 1 h, 24 h and 30 days. The lab divides them by
`LAB_TIME_SCALE`, and these tests pin both ends: scale 1 gives exactly the unscaled values,
and the default scale gives the 10 s, 4 min and 2 h that PLAN.md promises. Whether the
kernel then does what the ruleset says is `scripts/check-bans.sh`'s job.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import timedelta
from pathlib import Path

import pytest

from ndlab import edge

LAB_DIR = Path(__file__).resolve().parent.parent
TEMPLATE = (LAB_DIR / "site" / "edge.nft.template").read_text()
ALLOWLIST_LINES = (LAB_DIR / "site" / "allowlist.txt").read_text().splitlines()

DOCUMENTATION_RANGES = [
    ipaddress.ip_network(text)
    for text in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]

_UNITS = {"s": timedelta(seconds=1), "ms": timedelta(milliseconds=1)}
_TRAP_RULE = re.compile(
    r"^\s*tcp flags syn / fin,syn,rst,ack tcp dport @trap_ports "
    r"(?:ip6? saddr \. (?P<strikes>[12]) @strikes6? )?"
    r"(?:add|update) @strikes6? \{ ip6? saddr \. [12] "
    r"timeout (?P<memory>\d+)(?P<memory_unit>ms|s) \} "
    r"add @(?P<set>trap_ban6?) \{ ip6? saddr timeout (?P<ban>\d+)(?P<ban_unit>ms|s) \} "
    r"meta nftrace set 1 counter drop$"
)


def rendered(scale: int) -> str:
    return edge.render(TEMPLATE, scale, edge.parse_allowlist(ALLOWLIST_LINES))


def bans_in(ruleset: str) -> dict[tuple[str, int], timedelta]:
    """Ban length per (ban set, strikes already on record), read from the trap rules."""
    bans: dict[tuple[str, int], timedelta] = {}
    for line in ruleset.splitlines():
        rule = _TRAP_RULE.match(line)
        if rule:
            key = (rule["set"], int(rule["strikes"] or 0))
            assert key not in bans, f"two trap rules for {key}"
            bans[key] = int(rule["ban"]) * _UNITS[rule["ban_unit"]]
    return bans


def strike_memories_in(ruleset: str) -> set[timedelta]:
    return {
        int(rule["memory"]) * _UNITS[rule["memory_unit"]]
        for rule in map(_TRAP_RULE.match, ruleset.splitlines())
        if rule
    }


def rules_of_the_chain(ruleset: str) -> list[str]:
    """The chain's rules in order, without comments and without the hook line."""
    lines = ruleset.splitlines()
    start = next(index for index, line in enumerate(lines) if "chain prerouting {" in line)
    rules: list[str] = []
    for line in lines[start + 1 :]:
        text = line.strip()
        if text == "}":
            break
        if text and not text.startswith("#") and not text.startswith("type "):
            rules.append(text)
    return rules


def test_unscaled_durations_are_exactly_1h_24h_30d() -> None:
    assert edge.scaled_durations(1) == edge.UNSCALED
    assert edge.UNSCALED.tier1 == timedelta(hours=1)
    assert edge.UNSCALED.tier2 == timedelta(hours=24)
    assert edge.UNSCALED.tier3 == timedelta(days=30)


def test_ruleset_rendered_at_scale_1_bans_for_exactly_1h_24h_30d() -> None:
    bans = bans_in(rendered(1))

    for ban_set in ("trap_ban", "trap_ban6"):
        assert bans[ban_set, 0] == timedelta(hours=1)
        assert bans[ban_set, 1] == timedelta(hours=24)
        assert bans[ban_set, 2] == timedelta(days=30)
    assert len(bans) == 6


def test_default_scale_gives_10s_4min_2h() -> None:
    assert edge.DEFAULT_TIME_SCALE == 360
    assert edge.scaled_durations() == edge.scaled_durations(360)

    bans = bans_in(rendered(edge.DEFAULT_TIME_SCALE))

    assert bans["trap_ban", 0] == timedelta(seconds=10)
    assert bans["trap_ban", 1] == timedelta(minutes=4)
    assert bans["trap_ban", 2] == timedelta(hours=2)


def test_env_example_carries_the_default_scale() -> None:
    env_example = (LAB_DIR / ".env.example").read_text()

    assert f"\nLAB_TIME_SCALE={edge.DEFAULT_TIME_SCALE}\n" in env_example


@pytest.mark.parametrize("scale", [1, 2, 360, 1800, 3600])
def test_scaling_keeps_the_ratios(scale: int) -> None:
    durations = edge.scaled_durations(scale)

    assert durations.tier1 * scale == timedelta(hours=1)
    assert durations.tier2 == 24 * durations.tier1
    assert durations.tier3 == 30 * durations.tier2
    assert durations.strike_memory == 3 * durations.tier3


def test_strike_memory_is_90_days_unscaled_and_outlasts_tier_3() -> None:
    assert edge.UNSCALED.strike_memory == timedelta(days=90)
    assert strike_memories_in(rendered(1)) == {timedelta(days=90)}
    assert strike_memories_in(rendered(360)) == {timedelta(hours=6)}
    for scale in (1, 7, 360, 3600):
        durations = edge.scaled_durations(scale)
        assert durations.strike_memory > durations.tier3


def test_a_scale_that_does_not_divide_evenly_is_rounded_to_the_millisecond() -> None:
    durations = edge.scaled_durations(7)

    assert durations.tier1 == timedelta(milliseconds=514286)
    assert edge.nft_duration(durations.tier1) == "514286ms"
    assert edge.nft_duration(timedelta(seconds=10)) == "10s"


@pytest.mark.parametrize("text", ["360", " 360 ", "1", "3600", "0360"])
def test_scale_is_read_from_text(text: str) -> None:
    assert edge.parse_scale(text) == int(text)


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("0", id="zero"),
        pytest.param("-360", id="negative"),
        pytest.param("fast", id="not a number"),
        pytest.param("", id="empty"),
        pytest.param("3.5", id="fraction"),
        pytest.param("1e2", id="exponent"),
        pytest.param("٣٦٠", id="digits that are not ASCII"),
        pytest.param("3601", id="tier 1 under a second"),
    ],
)
def test_nonsensical_scale_is_rejected(text: str) -> None:
    with pytest.raises(edge.EdgeConfigError):
        edge.parse_scale(text)


@pytest.mark.parametrize("scale", [0, -1, 3601, 1.5, True, "360"])
def test_scaled_durations_rejects_a_bad_scale(scale: object) -> None:
    with pytest.raises(edge.EdgeConfigError):
        edge.scaled_durations(scale)  # type: ignore[arg-type]


def test_allowlist_file_holds_the_resolver_and_the_time_source() -> None:
    allowlist = edge.parse_allowlist(ALLOWLIST_LINES)

    assert ipaddress.ip_network("198.51.100.53/32") in allowlist
    assert ipaddress.ip_network("198.51.100.123/32") in allowlist


def test_allowlist_file_is_synthetic() -> None:
    for network in edge.parse_allowlist(ALLOWLIST_LINES):
        assert any(
            network.version == allowed.version and network.subnet_of(allowed)
            for allowed in DOCUMENTATION_RANGES
        ), f"{network} is outside the documentation ranges"


def test_allowlist_lines_take_addresses_prefixes_and_comments() -> None:
    allowlist = edge.parse_allowlist(
        ["# a comment", "", "198.51.100.53  # resolver", "192.0.2.0/28", "2001:db8::53"]
    )

    assert [str(network) for network in allowlist] == [
        "198.51.100.53/32",
        "192.0.2.0/28",
        "2001:db8::53/128",
    ]


@pytest.mark.parametrize(
    "line",
    ["resolver.example", "198.51.100.300", "198.51.100.53/24", "198.51.100.53 198.51.100.123"],
)
def test_allowlist_line_that_is_not_an_address_is_rejected(line: str) -> None:
    with pytest.raises(edge.EdgeConfigError, match="allowlist line 2"):
        edge.parse_allowlist(["198.51.100.53", line])


def test_rendered_ruleset_has_one_table_one_base_chain_at_prerouting_raw() -> None:
    ruleset = rendered(360)

    assert re.findall(r"^table .*$", ruleset, flags=re.MULTILINE) == ["table inet ndlab_edge {"]
    assert re.findall(r"^ *chain .*$", ruleset, flags=re.MULTILINE) == ["    chain prerouting {"]
    assert re.findall(r"^ *type \w+ hook .*$", ruleset, flags=re.MULTILINE) == [
        "        type filter hook prerouting priority raw; policy accept;"
    ]


def test_rules_come_in_the_planned_order() -> None:
    rules = rules_of_the_chain(rendered(360))

    assert rules[:6] == [
        "ip saddr @allowlist counter accept",
        "ip6 saddr @allowlist6 counter accept",
        "ip saddr @trap_ban counter drop",
        "ip6 saddr @trap_ban6 counter drop",
        "ip saddr @crowdsec_ban counter drop",
        "ip6 saddr @crowdsec_ban6 counter drop",
    ]
    assert all(_TRAP_RULE.match(rule) for rule in rules[6:12])
    # Last, the drop that holds when a set is full and no ban could be recorded. It adds
    # to no set and traces nothing.
    assert rules[12:] == ["tcp flags syn / fin,syn,rst,ack tcp dport @trap_ports counter drop"]
    # Nothing accepts or drops ahead of the allowlist, and nothing else ever accepts.
    assert [rule for rule in rules if rule.endswith("accept")] == rules[:2]


def test_rendered_sets_carry_the_allowlist_and_leave_no_placeholder() -> None:
    ruleset = rendered(360)

    assert "elements = { 198.51.100.53, 198.51.100.123 }" in ruleset
    assert "elements = { 2001:db8:5100::53, 2001:db8:5100::123 }" in ruleset
    assert "$" not in ruleset


def test_allowlist_sets_are_constant() -> None:
    ruleset = rendered(360)

    for name in ("allowlist", "allowlist6"):
        declaration = ruleset.split(f"set {name} {{", 1)[1].split("}", 1)[0]
        assert "flags constant, interval" in declaration


def test_empty_allowlist_family_renders_a_set_without_elements() -> None:
    ruleset = edge.render(TEMPLATE, 360, edge.parse_allowlist(["198.51.100.53"]))

    assert "elements = { 198.51.100.53 }" in ruleset
    assert "elements = {  }" not in ruleset
    assert "2001:db8" not in ruleset


@pytest.mark.parametrize("template", ["timeout ${tier4}", "timeout $", "timeout ${tier1"])
def test_template_with_a_bad_placeholder_is_rejected(template: str) -> None:
    with pytest.raises(edge.EdgeConfigError, match="placeholder"):
        edge.render(template, 360, [])


def test_command_line_prints_the_ruleset(capsys: pytest.CaptureFixture[str]) -> None:
    status = edge.main(
        [
            "--template",
            str(LAB_DIR / "site" / "edge.nft.template"),
            "--allowlist",
            str(LAB_DIR / "site" / "allowlist.txt"),
            "--scale",
            "1",
        ]
    )

    assert status == 0
    assert capsys.readouterr().out == rendered(1)


@pytest.mark.parametrize("scale", ["0", "-1", "soon"])
def test_command_line_fails_without_output_on_a_bad_scale(
    scale: str, capsys: pytest.CaptureFixture[str]
) -> None:
    status = edge.main(
        [
            "--template",
            str(LAB_DIR / "site" / "edge.nft.template"),
            "--allowlist",
            str(LAB_DIR / "site" / "allowlist.txt"),
            f"--scale={scale}",
        ]
    )

    captured = capsys.readouterr()
    assert status == 2
    assert captured.out == ""
    assert "LAB_TIME_SCALE" in captured.err
