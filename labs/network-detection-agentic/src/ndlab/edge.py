"""Renders the edge ruleset of the lab's protected host (PLAN.md, section 4).

nftables does the work; this module only fills a template. It turns `LAB_TIME_SCALE` into
the three ban durations and the strike memory, reads the allowlist file, and substitutes
both into `site/edge.nft.template`. The site's entrypoint runs it and loads the result with
`nft -f`:

    python3 -m ndlab.edge --template edge.nft.template --allowlist allowlist.txt --scale 360

The module runs inside the `site` image on Debian's Python, so it uses the standard library
only.
"""

from __future__ import annotations

import argparse
import ipaddress
import string
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

#: What `LAB_TIME_SCALE` is when nobody sets it: 1 h becomes 10 s, 30 days become 2 h.
DEFAULT_TIME_SCALE = 360
#: Above this, tier 1 would be shorter than a second and a ban could expire before anyone
#: could observe it.
MAX_TIME_SCALE = 3600


class EdgeConfigError(ValueError):
    """The scale, the allowlist or the template cannot produce a ruleset."""


@dataclass(frozen=True)
class Durations:
    """Ban length per tier, and how long a trap hit is remembered."""

    tier1: timedelta
    tier2: timedelta
    tier3: timedelta
    strike_memory: timedelta


#: The durations the case study talks about, before scaling. The strike memory has to
#: outlast the longest ban, or an address released from tier 3 would start again at tier 1;
#: three times tier 3 is the lab's choice.
UNSCALED = Durations(
    tier1=timedelta(hours=1),
    tier2=timedelta(hours=24),
    tier3=timedelta(days=30),
    strike_memory=timedelta(days=90),
)

_MILLISECOND = timedelta(milliseconds=1)


def parse_scale(text: str) -> int:
    """Read `LAB_TIME_SCALE`: a whole number from 1 to `MAX_TIME_SCALE`."""
    cleaned = text.strip()
    if not (cleaned.isascii() and cleaned.isdigit()):
        raise EdgeConfigError(
            f"LAB_TIME_SCALE must be a whole number from 1 to {MAX_TIME_SCALE}, got {text!r}"
        )
    return _checked_scale(int(cleaned))


def _checked_scale(scale: int) -> int:
    if isinstance(scale, bool) or not isinstance(scale, int):
        raise EdgeConfigError(f"the time scale must be a whole number, got {scale!r}")
    if not 1 <= scale <= MAX_TIME_SCALE:
        raise EdgeConfigError(f"LAB_TIME_SCALE must be between 1 and {MAX_TIME_SCALE}, got {scale}")
    return scale


def scaled_durations(scale: int = DEFAULT_TIME_SCALE) -> Durations:
    """Divide every unscaled duration by `scale`, rounded to the millisecond nft accepts."""
    scale = _checked_scale(scale)

    def scaled(duration: timedelta) -> timedelta:
        return round(duration / scale / _MILLISECOND) * _MILLISECOND

    return Durations(
        tier1=scaled(UNSCALED.tier1),
        tier2=scaled(UNSCALED.tier2),
        tier3=scaled(UNSCALED.tier3),
        strike_memory=scaled(UNSCALED.strike_memory),
    )


def nft_duration(duration: timedelta) -> str:
    """Write a duration the way nft reads a timeout: whole seconds, or milliseconds."""
    milliseconds = duration // _MILLISECOND
    if milliseconds <= 0 or milliseconds * _MILLISECOND != duration:
        raise EdgeConfigError(f"{duration!r} is not a positive whole number of milliseconds")
    if milliseconds % 1000 == 0:
        return f"{milliseconds // 1000}s"
    return f"{milliseconds}ms"


type Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_allowlist(lines: Iterable[str]) -> list[Network]:
    """Read allowlist lines: one address or prefix each, `#` starts a comment."""
    networks: list[Network] = []
    for number, line in enumerate(lines, start=1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=True))
        except ValueError as error:
            raise EdgeConfigError(f"allowlist line {number}: {error}") from error
    return networks


def _elements(networks: Iterable[Network], version: int) -> str:
    """The `elements = { ... }` clause of a set, or nothing: nft rejects an empty list."""
    chosen = sorted(network for network in networks if network.version == version)
    if not chosen:
        return ""
    written = [
        str(network.network_address) if network.num_addresses == 1 else str(network)
        for network in chosen
    ]
    return f"elements = {{ {', '.join(written)} }}"


def render(template: str, scale: int, allowlist: Iterable[Network]) -> str:
    """Fill the ruleset template. An unknown or missing placeholder is an error."""
    durations = scaled_durations(scale)
    networks = list(allowlist)
    try:
        return string.Template(template).substitute(
            allowlist_v4_elements=_elements(networks, 4),
            allowlist_v6_elements=_elements(networks, 6),
            tier1=nft_duration(durations.tier1),
            tier2=nft_duration(durations.tier2),
            tier3=nft_duration(durations.tier3),
            strike_memory=nft_duration(durations.strike_memory),
        )
    except (KeyError, ValueError) as error:
        raise EdgeConfigError(f"ruleset template: bad placeholder: {error}") from error


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render the lab's edge ruleset to stdout.")
    parser.add_argument("--template", type=Path, required=True)
    parser.add_argument("--allowlist", type=Path, required=True)
    parser.add_argument("--scale", required=True, help="LAB_TIME_SCALE, as text")
    arguments = parser.parse_args(argv)
    try:
        scale = parse_scale(arguments.scale)
        allowlist = parse_allowlist(arguments.allowlist.read_text().splitlines())
        ruleset = render(arguments.template.read_text(), scale, allowlist)
    except (EdgeConfigError, OSError) as error:
        print(f"ndlab.edge: {error}", file=sys.stderr)
        return 2
    sys.stdout.write(ruleset)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
