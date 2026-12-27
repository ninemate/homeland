"""banprobe: timestamps every change of the edge ruleset's ban sets (PLAN.md, section 2).

It runs `nft -j monitor` in the site's network namespace and writes one JSON object per
line to the evidence volume. It is the clock for "time to ban", so what a timestamp means
is spelled out here:

- **Source.** The host's realtime clock (`CLOCK_REALTIME`, through `time.time_ns()`), read
  when banprobe receives the first line of the event from `nft monitor`. Containers share
  the host's clock, so the value compares directly with a sensor's capture timestamp. It
  is later than the kernel's own moment by the delivery through netlink and a pipe.
- **Format.** `ts` is RFC 3339 in UTC with microseconds (`2027-01-15T10:30:00.123456Z`);
  `epoch_ns` is the same instant as integer nanoseconds since the Unix epoch, for
  arithmetic without parsing.

Two kinds of event reach the monitor, and the record says which in `via`:

- `netlink`: a change made from user space, such as the firewall bouncer adding or deleting
  an element of `crowdsec_ban`. The kernel reports these as set events and nft prints them
  as JSON.
- `packet-path`: an element added by a rule while a packet is processed, which is how the
  trap ports fill `trap_ban`. The kernel sends no set event for those, so the trap rules
  switch on nftrace for the packet once the ban is in place, and the monitor shows the trace
  of that packet. nft prints trace events as text, also under `-j`: a "packet" line with the
  source address, then a "rule" line with the rule that banned it.

The kernel reports no event when an element times out. A ban's end is `ts` plus `timeout_s`.
"""

from __future__ import annotations

import argparse
import json
import re
import signal
import subprocess
import sys
import time
from collections import OrderedDict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

#: The lab's one table and the sets whose changes are bans.
TABLE = "ndlab_edge"
BAN_SETS = ("trap_ban", "trap_ban6", "crowdsec_ban", "crowdsec_ban6")

MONITOR_COMMAND = ("nft", "-j", "monitor")
#: How long `nft monitor` gets to build its cache and subscribe before banprobe says it
#: is listening.
SETTLE_SECONDS = 0.5

_TRACE_PACKET = re.compile(
    r"^trace id (?P<id>\S+) (?P<family>\S+) (?P<table>\S+) (?P<chain>\S+) packet: (?P<rest>.*)$"
)
_TRACE_RULE = re.compile(
    r"^trace id (?P<id>\S+) (?P<family>\S+) (?P<table>\S+) (?P<chain>\S+) rule (?P<rule>.*) "
    r"\(verdict (?P<verdict>\w+)\)$"
)
_SOURCE = re.compile(r"\bip6? saddr (?P<address>\S+)")
_DPORT = re.compile(r"\b(?:tcp|udp) dport (?P<port>\d+)")
_SET_ADD = re.compile(r"\badd @(?P<set>\w+) \{ ip6? saddr timeout (?P<timeout>\w+) \}")
_DURATION_PART = re.compile(r"(\d+)(ms|w|d|h|m|s)")
_UNIT_SECONDS = {"w": 604800.0, "d": 86400.0, "h": 3600.0, "m": 60.0, "s": 1.0, "ms": 0.001}

#: Packet lines waiting for their rule line. A trace that never gets one is dropped once
#: this many newer traces have arrived.
_PENDING_TRACES = 256


def parse_nft_duration(text: str) -> float:
    """Seconds in a duration as nft prints it: `2s`, `24m`, `1s500ms`, `30d`."""
    position = 0
    seconds = 0.0
    for match in _DURATION_PART.finditer(text):
        if match.start() != position:
            break
        seconds += int(match.group(1)) * _UNIT_SECONDS[match.group(2)]
        position = match.end()
    if position != len(text) or not text:
        raise ValueError(f"not an nft duration: {text!r}")
    return seconds


def format_timestamp(epoch_ns: int) -> str:
    """RFC 3339, UTC, microseconds."""
    moment = datetime.fromtimestamp(epoch_ns // 1_000_000_000, tz=UTC)
    return f"{moment:%Y-%m-%dT%H:%M:%S}.{epoch_ns % 1_000_000_000 // 1000:06d}Z"


class MonitorParser:
    """Turns lines of `nft -j monitor` into ban records.

    `feed` takes one line and the time it was read, and returns the records it completes:
    none for most lines, one per element for a set event, one for the rule line of a trace.
    """

    def __init__(self, table: str = TABLE, ban_sets: tuple[str, ...] = BAN_SETS) -> None:
        self._table = table
        self._ban_sets = frozenset(ban_sets)
        self._traces: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def feed(self, line: str, epoch_ns: int) -> list[dict[str, Any]]:
        line = line.strip()
        if line.startswith("{"):
            return self._set_event(line, epoch_ns)
        if line.startswith("trace id "):
            return self._trace_event(line, epoch_ns)
        return []

    def _set_event(self, line: str, epoch_ns: int) -> list[dict[str, Any]]:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            return []
        records: list[dict[str, Any]] = []
        for action in ("add", "delete"):
            element = (event.get(action) or {}).get("element")
            if not isinstance(element, dict):
                continue
            if element.get("table") != self._table or element.get("name") not in self._ban_sets:
                continue
            items = element.get("elem")
            if isinstance(items, dict):
                items = items.get("set")
            for item in items or []:
                detail = item.get("elem") if isinstance(item, dict) else None
                value = detail.get("val") if isinstance(detail, dict) else item
                timeout = detail.get("timeout") if isinstance(detail, dict) else None
                records.append(
                    _record(
                        epoch_ns,
                        action,
                        element["name"],
                        _address(value),
                        float(timeout) if timeout is not None else None,
                        "netlink",
                    )
                )
        return records

    def _trace_event(self, line: str, epoch_ns: int) -> list[dict[str, Any]]:
        packet = _TRACE_PACKET.match(line)
        if packet:
            source = _SOURCE.search(packet["rest"])
            if packet["table"] == self._table and source:
                port = _DPORT.search(packet["rest"])
                self._traces[packet["id"]] = {
                    "epoch_ns": epoch_ns,
                    "address": source["address"],
                    "dport": int(port["port"]) if port else None,
                }
                while len(self._traces) > _PENDING_TRACES:
                    self._traces.popitem(last=False)
            return []

        rule = _TRACE_RULE.match(line)
        if not rule or rule["table"] != self._table or rule["verdict"] != "drop":
            return []
        seen = self._traces.pop(rule["id"], None)
        if seen is None:
            return []
        records: list[dict[str, Any]] = []
        for added in _SET_ADD.finditer(rule["rule"]):
            if added["set"] not in self._ban_sets:
                continue
            try:
                timeout = parse_nft_duration(added["timeout"])
            except ValueError:
                continue
            records.append(
                _record(
                    seen["epoch_ns"],
                    "add",
                    added["set"],
                    seen["address"],
                    timeout,
                    "packet-path",
                    seen["dport"],
                )
            )
        return records


def _address(value: Any) -> str:
    if isinstance(value, dict) and isinstance(value.get("prefix"), dict):
        prefix = value["prefix"]
        return f"{prefix.get('addr')}/{prefix.get('len')}"
    return value if isinstance(value, str) else json.dumps(value)


def _record(
    epoch_ns: int,
    event: str,
    set_name: str,
    address: str,
    timeout_s: float | None,
    via: str,
    dport: int | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "ts": format_timestamp(epoch_ns),
        "epoch_ns": epoch_ns,
        "event": event,
        "set": set_name,
        "address": address,
        "timeout_s": timeout_s,
        "via": via,
    }
    if dport is not None:
        record["dport"] = dport
    return record


def _write(record: dict[str, Any], log: TextIO) -> None:
    line = json.dumps(record)
    log.write(line + "\n")
    log.flush()
    print(line, flush=True)


def run(log_path: Path) -> int:
    """Follow `nft -j monitor` until it ends; append every ban record to `log_path`."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    monitor = subprocess.Popen(MONITOR_COMMAND, stdout=subprocess.PIPE, text=True, bufsize=1)
    assert monitor.stdout is not None

    stopping = False

    def stop(_signal: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True
        monitor.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    parser = MonitorParser()
    with log_path.open("a", encoding="utf-8") as log:
        # nft loads the ruleset and subscribes before it prints anything, and it has no
        # way to say that it is ready. Wait a moment, and only then tell the world.
        time.sleep(SETTLE_SECONDS)
        if monitor.poll() is None:
            now = time.time_ns()
            _write(
                {
                    "ts": format_timestamp(now),
                    "epoch_ns": now,
                    "event": "start",
                    "table": TABLE,
                    "sets": list(BAN_SETS),
                },
                log,
            )
        for line in monitor.stdout:
            read_at = time.time_ns()
            for record in parser.feed(line, read_at):
                _write(record, log)

    status = monitor.wait()
    if stopping:
        return 0
    print(f"ndlab.banprobe: nft monitor ended with status {status}", file=sys.stderr)
    return status or 1


def main(argv: list[str] | None = None) -> int:
    arguments = argparse.ArgumentParser(description="Timestamp changes of the lab's ban sets.")
    arguments.add_argument("--log", type=Path, required=True, help="JSON Lines file to append to")
    return run(arguments.parse_args(argv).log)


if __name__ == "__main__":
    raise SystemExit(main())
