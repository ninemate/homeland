"""Builds the simulated state each alert is triaged against (PLAN.md, section 5).

A snapshot is reconstructed from what `banprobe` recorded, never invented. For each alert:

- **The instant** is the last record that adds the alert's source to a ban set between its
  first packet and the end of the settle window, because the ban can come after the last
  packet of a burst. Without such a record it is the end of the window.
- **The bans** are those recorded up to that instant, for any address, that had neither
  expired nor been deleted. The time left is the tier's duration minus the time since the
  record, both unscaled.
- **What is missing is flagged**, not filled in: `ban_missing` when no ban of the source was
  active at the instant, and `ban_log_incomplete` when `banprobe` was not listening, without
  a break, from before the first packet. With the second flag, "no ban" may only mean that
  nobody was looking.

    python3 -m ndlab.snapshots --bans bans.jsonl --alerts alerts.json \\
        --allowlist allowlist.txt --scale 360 --settle 3 --out sim/snapshots
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ndlab.banprobe import format_timestamp
from ndlab.edge import (
    UNSCALED,
    EdgeConfigError,
    Network,
    parse_allowlist,
    parse_scale,
    scaled_durations,
)
from ndlab.simstate import Ban, SimulatedState, normalise_address

SNAPSHOT_FORMAT = 1

BAN_MISSING = "ban_missing"
BAN_LOG_INCOMPLETE = "ban_log_incomplete"

#: Which enforcement path fills which set of the edge ruleset.
PATHS = {
    "trap_ban": "trap",
    "trap_ban6": "trap",
    "crowdsec_ban": "crowdsec",
    "crowdsec_ban6": "crowdsec",
}

_SECOND = 1_000_000_000


class SeedError(ValueError):
    """The evidence cannot be turned into a snapshot without guessing."""


@dataclass(frozen=True)
class Alert:
    """What the harness knows about an alert. The two times delimit the source's burst."""

    alert_id: int
    source_ip: str
    #: The rule that raised it, a name chosen by the lab or the tool, never by the sender.
    scenario: str
    first_packet_ns: int
    last_packet_ns: int

    def __post_init__(self) -> None:
        if type(self.alert_id) is not int or self.alert_id < 1:
            raise SeedError(f"alert id must be a positive whole number, got {self.alert_id!r}")
        if self.source_ip != normalise_address(self.source_ip):
            raise SeedError(f"alert {self.alert_id}: write the source as a plain address")
        if self.first_packet_ns > self.last_packet_ns:
            raise SeedError(f"alert {self.alert_id}: the last packet is before the first")


@dataclass(frozen=True)
class BanRecord:
    epoch_ns: int
    event: str
    set_name: str
    address: str
    timeout_s: float | None


@dataclass(frozen=True)
class BanLog:
    #: When banprobe said it was listening. More than one: it was restarted.
    starts: tuple[int, ...]
    records: tuple[BanRecord, ...]


def read_ban_log(lines: Iterable[str]) -> BanLog:
    """Read `banprobe/bans.jsonl`. A line that cannot be read is an error, not a gap."""
    starts: list[int] = []
    records: list[BanRecord] = []
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            if entry["event"] == "start":
                starts.append(int(entry["epoch_ns"]))
                continue
            record = BanRecord(
                int(entry["epoch_ns"]),
                entry["event"],
                entry["set"],
                normalise_address(entry["address"]),
                entry["timeout_s"],
            )
        except (ValueError, KeyError, TypeError) as error:
            raise SeedError(f"ban log line {number}: {error!r}") from error
        if record.event not in ("add", "delete") or record.set_name not in PATHS:
            raise SeedError(f"ban log line {number}: unknown event or set")
        if record.event == "add" and not (record.timeout_s and record.timeout_s > 0):
            raise SeedError(f"ban log line {number}: a ban without a timeout has no tier")
        records.append(record)
    return BanLog(tuple(sorted(starts)), tuple(sorted(records, key=lambda record: record.epoch_ns)))


def tier_of(timeout_s: float, scale: int) -> int:
    """The tier a recorded timeout stands for.

    The bouncer hands the kernel what is left of a decision when it fetches it, so a timeout
    can be a little shorter than its tier, never longer.
    """
    durations = scaled_durations(scale)
    for tier, duration in enumerate((durations.tier1, durations.tier2, durations.tier3), start=1):
        if timeout_s <= duration.total_seconds():
            return tier
    raise SeedError(f"a ban of {timeout_s} s is longer than tier 3 at scale {scale}")


def _active_bans(log: BanLog, instant_ns: int, scale: int) -> list[Ban]:
    active: dict[tuple[str, str], BanRecord] = {}
    for record in log.records:
        if record.epoch_ns > instant_ns:
            break
        key = (record.set_name, record.address)
        if record.event == "delete":
            active.pop(key, None)
        elif record.epoch_ns + record.timeout_s * _SECOND > instant_ns:
            active[key] = record
        else:
            active.pop(key, None)
    bans: list[Ban] = []
    for number, record in enumerate(active.values(), start=1):
        tier = tier_of(record.timeout_s, scale)
        full = (UNSCALED.tier1, UNSCALED.tier2, UNSCALED.tier3)[tier - 1].total_seconds()
        elapsed = (instant_ns - record.epoch_ns) / _SECOND * scale
        bans.append(
            Ban(
                id=number,
                address=record.address,
                tier=tier,
                path=PATHS[record.set_name],
                duration_s=int(full),
                expires_in_s=max(1, round(full - elapsed)),
            )
        )
    return bans


def build_snapshot(
    alert: Alert, log: BanLog, allowlist: Iterable[Network], *, scale: int, settle_s: float
) -> dict[str, Any]:
    """The state for one alert, as the JSON document the triage reads."""
    window_end = alert.last_packet_ns + round(settle_s * _SECOND)
    added = [
        record.epoch_ns
        for record in log.records
        if record.event == "add"
        and record.address == alert.source_ip
        and alert.first_packet_ns <= record.epoch_ns <= window_end
    ]
    instant = added[-1] if added else window_end
    bans = _active_bans(log, instant, scale)

    flags: list[str] = []
    if not any(ban.address == alert.source_ip for ban in bans):
        flags.append(BAN_MISSING)
    listening = [start for start in log.starts if start <= instant]
    if len(listening) != 1 or listening[0] > alert.first_packet_ns:
        flags.append(BAN_LOG_INCOMPLETE)

    return {
        "format": SNAPSHOT_FORMAT,
        "alert": {
            "alert_id": alert.alert_id,
            "source_ip": alert.source_ip,
            "scenario": alert.scenario,
        },
        "flags": flags,
        "taken_at": format_timestamp(instant),
        "time_scale": scale,
        "settle_s": settle_s,
        "state": SimulatedState([str(network) for network in allowlist], bans).to_dict(),
    }


def write_snapshots(
    alerts: Iterable[Alert],
    log: BanLog,
    allowlist: Iterable[Network],
    directory: Path,
    *,
    scale: int,
    settle_s: float,
) -> list[Path]:
    """One file per alert, named by its id. An existing snapshot is never overwritten."""
    networks = list(allowlist)
    # All of them first, so that broken evidence leaves no half-written directory.
    snapshots = [
        build_snapshot(alert, log, networks, scale=scale, settle_s=settle_s) for alert in alerts
    ]
    directory.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for snapshot in snapshots:
        path = directory / f"alert-{snapshot['alert']['alert_id']:04d}.json"
        with path.open("x", encoding="utf-8") as file:
            file.write(json.dumps(snapshot, indent=1) + "\n")
        written.append(path)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build one simulated state per alert.")
    parser.add_argument("--bans", type=Path, required=True, help="banprobe's bans.jsonl")
    parser.add_argument("--alerts", type=Path, required=True, help="JSON list of alerts")
    parser.add_argument("--allowlist", type=Path, required=True)
    parser.add_argument("--scale", required=True, help="the LAB_TIME_SCALE of the play")
    parser.add_argument("--settle", type=float, required=True, help="settle window in seconds")
    parser.add_argument("--out", type=Path, required=True)
    arguments = parser.parse_args(argv)
    try:
        written = write_snapshots(
            [Alert(**alert) for alert in json.loads(arguments.alerts.read_text("utf-8"))],
            read_ban_log(arguments.bans.read_text("utf-8").splitlines()),
            parse_allowlist(arguments.allowlist.read_text("utf-8").splitlines()),
            arguments.out,
            scale=parse_scale(arguments.scale),
            settle_s=arguments.settle,
        )
    except (SeedError, EdgeConfigError, OSError, ValueError, TypeError) as error:
        print(f"ndlab.snapshots: {error}", file=sys.stderr)
        return 1
    print(f"{len(written)} snapshot(s) in {arguments.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
