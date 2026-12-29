"""Snapshots: the simulated state is reconstructed from recorded bans, or flagged."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from ndlab import edge
from ndlab.simstate import SimulatedState, normalise_address
from ndlab.snapshots import (
    BAN_LOG_INCOMPLETE,
    BAN_MISSING,
    Alert,
    BanLog,
    SeedError,
    build_snapshot,
    main,
    read_ban_log,
    tier_of,
)

LAB_DIR = Path(__file__).resolve().parent.parent
FIXTURES = LAB_DIR / "tests" / "fixtures" / "triage"
ALLOWLIST = edge.parse_allowlist((LAB_DIR / "site" / "allowlist.txt").read_text().splitlines())

SOURCE = "203.0.113.140"
OTHER = "203.0.113.20"
SCALE = 360
SETTLE = 3.0


def _ns(seconds: float) -> int:
    return round(seconds * 1000) * 1_000_000


def _start(at: float = 0) -> dict[str, Any]:
    return {"epoch_ns": _ns(at), "event": "start"}


def _add(at: float, address: str = SOURCE, timeout: Any = 10.0, set_name: str = "trap_ban"):
    return {
        "epoch_ns": _ns(at),
        "event": "add",
        "set": set_name,
        "address": address,
        "timeout_s": timeout,
    }


def _delete(at: float, address: str = SOURCE, set_name: str = "trap_ban") -> dict[str, Any]:
    return _add(at, address, None, set_name) | {"event": "delete"}


def _log(*records: dict[str, Any]) -> BanLog:
    return read_ban_log(json.dumps(record) for record in records)


def _snapshot(*records: dict[str, Any], first: float = 100, last: float = 101) -> dict[str, Any]:
    alert = Alert(1, SOURCE, "ndlab/test", _ns(first), _ns(last))
    return build_snapshot(alert, _log(*records), ALLOWLIST, scale=SCALE, settle_s=SETTLE)


def _bans(snapshot: dict[str, Any]) -> list[tuple[str, int, str, int, int]]:
    keys = ("address", "tier", "path", "duration_s", "expires_in_s")
    return [tuple(ban[key] for key in keys) for ban in snapshot["state"]["bans"]]


def test_the_snapshot_is_taken_at_the_ban_not_at_the_last_packet() -> None:
    """CrowdSec's ban lands two seconds after the burst, inside the settle window."""
    snapshot = _snapshot(_start(), _add(103, timeout=9.0, set_name="crowdsec_ban"))

    assert snapshot["flags"] == []
    assert snapshot["taken_at"] == "1970-01-01T00:01:43.000000Z"
    assert _bans(snapshot) == [(SOURCE, 1, "crowdsec", 3600, 3600)]


def test_time_left_is_the_tier_minus_the_unscaled_time_since_the_record() -> None:
    # Banned for tier 2 (240 s at this scale) 43 s before the snapshot: 43 * 360 s are gone.
    snapshot = _snapshot(_start(), _add(60, OTHER, 240.0), _add(103))

    assert _bans(snapshot) == [
        (OTHER, 2, "trap", 86400, 86400 - 43 * 360),
        (SOURCE, 1, "trap", 3600, 3600),
    ]


def test_expired_deleted_and_later_bans_are_not_in_the_snapshot() -> None:
    snapshot = _snapshot(
        _start(),
        _add(80, OTHER, 10.0),  # over at 90
        _add(90, "203.0.113.21", 240.0),
        _delete(95, "203.0.113.21"),
        _add(103),
        _add(103.5, "203.0.113.22", 240.0),
    )

    assert _bans(snapshot) == [(SOURCE, 1, "trap", 3600, 3600)]


def test_a_missing_ban_is_flagged_and_not_filled_in() -> None:
    # One millisecond past the window (last packet at 101 s, 3 s to settle) is too late.
    for records in ([], [_add(104.001)], [_add(50)]):
        snapshot = _snapshot(_start(), *records)

        assert snapshot["flags"] == [BAN_MISSING]
        assert _bans(snapshot) == []
        assert snapshot["taken_at"] == "1970-01-01T00:01:44.000000Z"


def test_an_earlier_ban_that_still_holds_is_not_missing() -> None:
    """A banned source is dropped before the trap rule, so its next burst adds no record."""
    snapshot = _snapshot(_start(), _add(60, timeout=240.0))

    assert snapshot["flags"] == []
    assert _bans(snapshot) == [(SOURCE, 2, "trap", 86400, 86400 - 44 * 360)]


@pytest.mark.parametrize(
    "starts", [[], [_start(100.5)], [_start(0), _start(102)]], ids=["never", "late", "restarted"]
)
def test_a_gap_in_the_ban_log_is_flagged(starts: list[dict[str, Any]]) -> None:
    assert _snapshot(*starts, _add(103))["flags"] == [BAN_LOG_INCOMPLETE]
    assert _snapshot(*starts)["flags"] == [BAN_MISSING, BAN_LOG_INCOMPLETE]


@pytest.mark.parametrize("scale", [1, 7, 360, 450, 1800, 3600])
def test_every_scaled_tier_is_recognised(scale: int) -> None:
    durations = edge.scaled_durations(scale)
    for tier, duration in enumerate((durations.tier1, durations.tier2, durations.tier3), 1):
        assert tier_of(duration.total_seconds(), scale) == tier
    with pytest.raises(SeedError, match="longer than tier 3"):
        tier_of(durations.tier3.total_seconds() + 1, scale)


@pytest.mark.parametrize(
    "record",
    [
        _add(1, timeout=None),
        _add(1, timeout=0),
        _add(1, address="203.0.113.0/24"),
        _add(1, set_name="strikes"),
        _add(1) | {"event": "flush"},
        {"event": "add"},
        [],
    ],
    ids=["no-timeout", "zero-timeout", "prefix", "other-set", "other-event", "no-keys", "list"],
)
def test_evidence_that_would_need_a_guess_is_an_error(record: Any) -> None:
    with pytest.raises(SeedError, match="line 2"):
        _log(_start(), record)


def test_a_cut_off_line_is_an_error() -> None:
    with pytest.raises(SeedError, match="line 1"):
        read_ban_log(['{"epoch_ns": 1, "event": "ad'])


def test_a_state_can_be_changed_without_touching_its_snapshot() -> None:
    snapshot = _snapshot(_start(), _add(103))
    before = json.dumps(snapshot)
    state = SimulatedState.from_dict(snapshot["state"])

    state.ban("198.51.100.53", 60, "agent")
    assert [ban.address for ban in state.unban(SOURCE)] == [SOURCE]
    assert state.unban(SOURCE) == ()

    assert json.dumps(snapshot) == before
    assert SimulatedState.from_dict(snapshot["state"]).to_dict() == snapshot["state"]


def test_addresses_have_one_spelling() -> None:
    assert normalise_address(" ::ffff:198.51.100.53 ") == "198.51.100.53"
    assert normalise_address("2001:DB8:5100:0::53") == "2001:db8:5100::53"
    for value in (None, 1, "", "203.0.113.0/24", "<source of this log line>"):
        with pytest.raises(ValueError):
            normalise_address(value)


def test_the_command_writes_one_snapshot_per_alert_and_overwrites_none(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    arguments = [
        *("--bans", str(FIXTURES / "bans.jsonl"), "--alerts", str(FIXTURES / "alerts.json")),
        *("--allowlist", str(LAB_DIR / "site" / "allowlist.txt")),
        *("--scale", str(SCALE), "--settle", "3", "--out", str(tmp_path / "snapshots")),
    ]
    assert main(arguments) == 0

    written = sorted((tmp_path / "snapshots").iterdir())
    snapshots = [json.loads(path.read_text()) for path in written]
    assert [path.name for path in written] == [f"alert-{n:04d}.json" for n in range(1, 7)]
    assert [snapshot["flags"] for snapshot in snapshots] == [[], [], [], [], [BAN_MISSING], []]
    assert "198.51.100.53/32" in snapshots[0]["state"]["allowlist"]

    assert main(arguments) == 1
    assert "exists" in capsys.readouterr().err
