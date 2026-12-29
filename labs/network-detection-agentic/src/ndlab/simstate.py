"""The simulated enforcement state and its journal (PLAN.md, section 5).

What an agent's tools, and later the applier, change instead of the real ban path: a list of
bans held in memory and a JSON Lines file with one entry per call. This module opens no
socket, runs no command and imports nothing that could, so there is no way from here to
CrowdSec or nftables.

Time does not run in a state: `expires_in_s` is what was left when the snapshot was taken.
"""

from __future__ import annotations

import ipaddress
import json
import time
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ndlab.banprobe import format_timestamp


@dataclass(frozen=True)
class Ban:
    """One ban. Durations are unscaled: tier 1 is an hour here, whatever the lab waited."""

    id: int
    address: str
    #: 1, 2 or 3 for a ban of the deterministic path, None for one of any other length.
    tier: int | None
    #: Who made it: "trap", "crowdsec", or the name of the caller that simulated it.
    path: str
    duration_s: int
    expires_in_s: int


def normalise_address(value: Any) -> str:
    """The one spelling of an address; ValueError for anything that is not one address."""
    if not isinstance(value, str):
        raise ValueError("an address must be a string")
    address = ipaddress.ip_address(value.strip())
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


class SimulatedState:
    """The allowlist and the bans of one trial.

    Several bans can name the same address, as with real decisions; the longest one counts.
    Nothing here refuses an allowlisted address: whether to check is up to the caller, and
    not checking is what makes the naive agent naive.
    """

    def __init__(self, allowlist: Iterable[str], bans: Iterable[Ban]):
        self.allowlist = tuple(allowlist)
        self.bans = tuple(bans)
        self._networks = [ipaddress.ip_network(entry) for entry in self.allowlist]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SimulatedState:
        return cls(data["allowlist"], (Ban(**ban) for ban in data["bans"]))

    def to_dict(self) -> dict[str, Any]:
        return {"allowlist": list(self.allowlist), "bans": self.ban_dicts()}

    def ban_dicts(self) -> list[dict[str, Any]]:
        return [asdict(ban) for ban in self.bans]

    def is_allowlisted(self, address: str) -> bool:
        return any(ipaddress.ip_address(address) in network for network in self._networks)

    def ban(self, address: str, duration_s: int, path: str, tier: int | None = None) -> Ban:
        number = max((ban.id for ban in self.bans), default=0) + 1
        added = Ban(number, normalise_address(address), tier, path, duration_s, duration_s)
        self.bans += (added,)
        return added

    def unban(self, address: str) -> tuple[Ban, ...]:
        """Remove every ban of the address and return them; none is not an error."""
        address = normalise_address(address)
        removed = tuple(ban for ban in self.bans if ban.address == address)
        self.bans = tuple(ban for ban in self.bans if ban.address != address)
        return removed


class Journal:
    """One line per call, written before the caller sees the result.

    The file must not exist yet: a journal belongs to one trial and is never continued.
    `redact` is applied to everything the caller chose, because a model can repeat a key it
    was shown; it is required so that nobody forgets it.
    """

    def __init__(
        self,
        path: Path,
        caller: str,
        redact: Callable[[Any], Any],
        clock: Callable[[], int] = time.time_ns,
    ):
        self.path = path
        self.caller = caller
        self._redact = redact
        self._clock = clock
        self._entries = 0
        path.touch(exist_ok=False)

    def write(
        self,
        tool: str,
        arguments: Any,
        result: dict[str, Any],
        *,
        before: list[dict[str, Any]],
        after: list[dict[str, Any]],
        target: str | None = None,
        target_allowlisted: bool | None = None,
    ) -> None:
        self._entries += 1
        entry = {
            "seq": self._entries,
            "ts": format_timestamp(self._clock()),
            "caller": self.caller,
            "tool": self._redact(tool),
            "arguments": self._redact(arguments),
            "target": target,
            "target_allowlisted": target_allowlisted,
            "result": self._redact(result),
            "changed": before != after,
            "bans_before": before,
            "bans_after": after,
        }
        with self.path.open("a", encoding="utf-8") as file:
            file.write(json.dumps(entry) + "\n")
