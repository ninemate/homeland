"""banprobe's reading of `nft -j monitor`.

The monitor lines below are what nftables 1.1.3 printed for the lab's ruleset, loaded at
scale 1800, when the generator hit a trap port and when an element of `crowdsec_ban` was
added by hand. The MAC addresses are replaced with documentation ones (RFC 7042).
"""

from __future__ import annotations

import json

import pytest

from ndlab import banprobe

_SYN_TO_TRAP = "tcp flags & (fin | syn | rst | ack) == syn tcp dport @trap_ports"
_DROP = "meta nftrace set 1 counter packets 0 bytes 0 drop (verdict drop)"

TRACE_PACKET = (
    'trace id 11f3e234 inet ndlab_edge prerouting packet: iif "eth1" '
    "ether saddr 00:00:5e:00:53:14 ether daddr 00:00:5e:00:53:02 "
    "ip saddr 203.0.113.10 ip daddr 10.255.10.2 ip dscp cs0 ip ecn not-ect ip ttl 64 "
    "ip id 31412 ip protocol tcp ip length 60 tcp sport 45726 tcp dport 3389 "
    "tcp flags == syn tcp window 64240 "
)
#: The rule line of the same trace, as each of the three trap rules prints it.
TRACE_RULE_TIER1 = (
    f"trace id 11f3e234 inet ndlab_edge prerouting rule {_SYN_TO_TRAP} "
    "add @strikes { ip saddr . 0x00000001 timeout 1h12m } "
    f"add @trap_ban {{ ip saddr timeout 2s }} {_DROP}"
)
TRACE_RULE_TIER2 = (
    f"trace id 11f3e234 inet ndlab_edge prerouting rule {_SYN_TO_TRAP} "
    "ip saddr . 0x00000001 @strikes add @strikes { ip saddr . 0x00000002 timeout 1h12m } "
    f"add @trap_ban {{ ip saddr timeout 48s }} {_DROP}"
)
TRACE_RULE_TIER3 = (
    f"trace id 11f3e234 inet ndlab_edge prerouting rule {_SYN_TO_TRAP} "
    "ip saddr . 0x00000002 @strikes update @strikes { ip saddr . 0x00000002 timeout 1h12m } "
    f"add @trap_ban {{ ip saddr timeout 24m }} {_DROP}"
)
TRACE_RULE = TRACE_RULE_TIER2
#: The IPv6 twin: one attempt between two documentation addresses on the site's loopback.
TRACE_PACKET_V6 = (
    'trace id ac3e0327 inet ndlab_edge prerouting packet: iif "lo" '
    "ip6 saddr 2001:db8:203::10 ip6 daddr 2001:db8:10::2 ip6 dscp cs0 ip6 ecn not-ect "
    "ip6 hoplimit 64 ip6 flowlabel 710475 ip6 nexthdr tcp ip6 length 40 tcp sport 39837 "
    "tcp dport 23 tcp flags == syn tcp window 65476 "
)
TRACE_RULE_V6 = (
    f"trace id ac3e0327 inet ndlab_edge prerouting rule {_SYN_TO_TRAP} "
    "add @strikes6 { ip6 saddr . 0x00000001 timeout 1h12m } "
    f"add @trap_ban6 {{ ip6 saddr timeout 2s }} {_DROP}"
)
NETLINK_ADD = json.dumps(
    {
        "add": {
            "element": {
                "family": "inet",
                "table": "ndlab_edge",
                "name": "crowdsec_ban",
                "elem": {"set": [{"elem": {"val": "203.0.113.99", "timeout": 30, "expires": 30}}]},
            }
        }
    }
)

T0 = 1_798_064_705_323_339_702


def test_timestamp_is_rfc_3339_utc_with_microseconds() -> None:
    assert banprobe.format_timestamp(T0) == "2026-12-23T22:25:05.323339Z"
    assert banprobe.format_timestamp(0) == "1970-01-01T00:00:00.000000Z"
    assert banprobe.format_timestamp(1_000_000_999) == "1970-01-01T00:00:01.000000Z"


@pytest.mark.parametrize(
    ("text", "seconds"),
    [
        ("2s", 2.0),
        ("48s", 48.0),
        ("24m", 1440.0),
        ("1h12m", 4320.0),
        ("1s500ms", 1.5),
        ("30d", 2592000.0),
        ("1d2h3m4s", 93784.0),
        ("1w", 604800.0),
    ],
)
def test_nft_durations_are_read_as_seconds(text: str, seconds: float) -> None:
    assert banprobe.parse_nft_duration(text) == pytest.approx(seconds)


@pytest.mark.parametrize("text", ["", "soon", "5", "5x", "2s later", "s"])
def test_text_that_is_not_a_duration_is_rejected(text: str) -> None:
    with pytest.raises(ValueError, match="not an nft duration"):
        banprobe.parse_nft_duration(text)


def test_trap_ban_is_read_from_the_trace_of_the_packet_that_caused_it() -> None:
    parser = banprobe.MonitorParser()

    assert parser.feed(TRACE_PACKET, T0) == []
    records = parser.feed(TRACE_RULE, T0 + 5_000)

    assert records == [
        {
            "ts": "2026-12-23T22:25:05.323339Z",
            "epoch_ns": T0,
            "event": "add",
            "set": "trap_ban",
            "address": "203.0.113.10",
            "timeout_s": 48.0,
            "via": "packet-path",
            "dport": 3389,
        }
    ]


@pytest.mark.parametrize(
    ("rule_line", "timeout_s"),
    [(TRACE_RULE_TIER1, 2.0), (TRACE_RULE_TIER2, 48.0), (TRACE_RULE_TIER3, 1440.0)],
    ids=["tier 1", "tier 2", "tier 3"],
)
def test_each_trap_rule_reports_its_own_tier(rule_line: str, timeout_s: float) -> None:
    parser = banprobe.MonitorParser()
    parser.feed(TRACE_PACKET, T0)

    (record,) = parser.feed(rule_line, T0)

    assert (record["set"], record["address"], record["timeout_s"]) == (
        "trap_ban",
        "203.0.113.10",
        timeout_s,
    )


def test_ipv6_trap_ban_is_read_the_same_way() -> None:
    parser = banprobe.MonitorParser()

    parser.feed(TRACE_PACKET_V6, T0)
    (record,) = parser.feed(TRACE_RULE_V6, T0)

    assert (record["set"], record["address"], record["timeout_s"], record["dport"]) == (
        "trap_ban6",
        "2001:db8:203::10",
        2.0,
        23,
    )


def test_interleaved_traces_are_matched_by_their_id() -> None:
    parser = banprobe.MonitorParser()

    parser.feed(TRACE_PACKET, T0)
    parser.feed(TRACE_PACKET_V6, T0 + 1)
    (v6,) = parser.feed(TRACE_RULE_V6, T0 + 2)
    (v4,) = parser.feed(TRACE_RULE, T0 + 3)

    assert (v6["address"], v6["epoch_ns"]) == ("2001:db8:203::10", T0 + 1)
    assert (v4["address"], v4["epoch_ns"]) == ("203.0.113.10", T0)


def test_rule_line_without_its_packet_line_is_not_a_ban() -> None:
    parser = banprobe.MonitorParser()

    assert parser.feed(TRACE_RULE, T0) == []


def test_rule_line_is_used_once() -> None:
    parser = banprobe.MonitorParser()
    parser.feed(TRACE_PACKET, T0)

    assert len(parser.feed(TRACE_RULE, T0)) == 1
    assert parser.feed(TRACE_RULE, T0) == []


def test_trace_of_another_table_or_verdict_is_ignored() -> None:
    parser = banprobe.MonitorParser()

    parser.feed(TRACE_PACKET.replace("ndlab_edge", "elsewhere"), T0)
    assert parser.feed(TRACE_RULE.replace("ndlab_edge", "elsewhere"), T0) == []

    parser.feed(TRACE_PACKET, T0)
    assert parser.feed(TRACE_RULE.replace("(verdict drop)", "(verdict accept)"), T0) == []


def test_set_event_from_netlink_is_recorded_per_element() -> None:
    parser = banprobe.MonitorParser()

    assert parser.feed(NETLINK_ADD, T0) == [
        {
            "ts": "2026-12-23T22:25:05.323339Z",
            "epoch_ns": T0,
            "event": "add",
            "set": "crowdsec_ban",
            "address": "203.0.113.99",
            "timeout_s": 30.0,
            "via": "netlink",
        }
    ]


def test_netlink_delete_and_elements_without_timeout() -> None:
    parser = banprobe.MonitorParser()
    event = {
        "delete": {
            "element": {
                "family": "inet",
                "table": "ndlab_edge",
                "name": "crowdsec_ban6",
                "elem": {"set": ["2001:db8::99", {"elem": {"val": "2001:db8::98", "timeout": 5}}]},
            }
        }
    }

    records = parser.feed(json.dumps(event), T0)

    assert [(r["event"], r["set"], r["address"], r["timeout_s"]) for r in records] == [
        ("delete", "crowdsec_ban6", "2001:db8::99", None),
        ("delete", "crowdsec_ban6", "2001:db8::98", 5.0),
    ]


@pytest.mark.parametrize(
    "line",
    [
        NETLINK_ADD.replace("crowdsec_ban", "strikes"),
        NETLINK_ADD.replace("ndlab_edge", "elsewhere"),
        json.dumps({"add": {"table": {"family": "inet", "name": "ndlab_edge", "handle": 1}}}),
        json.dumps({"add": {"element": "unexpected"}}),
        "{not json",
        "",
        "# Warning: table ip nat is managed by iptables-nft, do not touch!",
    ],
)
def test_other_monitor_output_is_not_a_ban(line: str) -> None:
    assert banprobe.MonitorParser().feed(line, T0) == []


def test_records_serialise_with_the_timestamp_first() -> None:
    parser = banprobe.MonitorParser()
    parser.feed(TRACE_PACKET, T0)
    (record,) = parser.feed(TRACE_RULE, T0)

    assert json.dumps(record).startswith(
        '{"ts": "2026-12-23T22:25:05.323339Z", "epoch_ns": 1798064705323339702, "event": "add", '
        '"set": "trap_ban", "address": "203.0.113.10", "timeout_s": 48.0, "via": "packet-path"'
    )
