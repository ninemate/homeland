#!/opt/venv/bin/python
"""Plays the edge ruleset's trap-port sequence against the running site and checks what a
client on the "internet" side can observe (PLAN.md, step 2).

It crafts the trap-port SYNs with scapy, spoofed ones included, and uses ordinary sockets
bound to the generator's identities for HTTP, so "dropped" and "answered" are what a real
client would see. It cannot look inside the site: scripts/check-bans.sh runs it and then
compares its "sent" lines with the kernel's sets and with the banprobe log.

Output, one line each:
    ok    <what held>
    FAIL  <what did not>
    sent  hit=<n> source=<address> dport=<port> epoch_ns=<when the trap SYN was sent>
Exit status 0 only if every check held.

With --burst N it does one thing instead: N spoofed SYNs from the allowlisted address to
each trap port and nothing else, no HTTP, so the caller can count exactly those packets on
the site. It prints "sent  burst source=<address> syns=<total>".
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import random
import sys
import time

from scapy.config import conf
from scapy.layers.inet import IP, TCP
from scapy.sendrecv import send

#: Every destination has to be on lab_wan: this script never sends anything elsewhere.
LAB_WAN = ipaddress.ip_network("10.255.10.0/24")

EXPECTED_BODY = "ndlab site placeholder"
#: How long a connection attempt may take before it counts as dropped. The site is one
#: bridge hop away, so an answer takes well under a millisecond.
DROPPED_AFTER = 0.3
#: How long a client that must get through may wait for its answer on a busy machine.
PATIENT = 2.0
#: How long before a ban's expected end the "still banned" probe is sent.
EARLY = 0.4
#: How long after a ban's expected end the site must answer again.
LATE = 3.0


class Checks:
    def __init__(self) -> None:
        self.failures = 0

    def expect(self, held: bool, description: str) -> None:
        if held:
            print(f"ok    {description}")
        else:
            print(f"FAIL  {description}")
            self.failures += 1


class Lab:
    def __init__(self, site: str, http_port: int) -> None:
        if ipaddress.ip_address(site) not in LAB_WAN:
            raise SystemExit(f"refusing to send to {site}: not in {LAB_WAN}")
        self.site = site
        self.http_port = http_port

    def reaches_site(self, source: str, timeout: float = DROPPED_AFTER) -> bool:
        """One HTTP request from `source`: did the site's page come back in time?"""
        connection = http.client.HTTPConnection(
            self.site, self.http_port, timeout=timeout, source_address=(source, 0)
        )
        try:
            connection.request("GET", "/")
            body = connection.getresponse().read().decode("utf-8", "replace").strip()
        except OSError:
            return False
        finally:
            connection.close()
        return body == EXPECTED_BODY

    def syn(self, source: str, dport: int) -> int:
        """Send one crafted SYN with `source` as its address; return when it was sent."""
        packet = IP(src=source, dst=self.site) / TCP(
            sport=random.randint(20000, 60000),
            dport=dport,
            flags="S",
            seq=random.getrandbits(32),
        )
        sent_at = time.time_ns()
        send(packet, verbose=False)
        return sent_at


def banned_for(lab: Lab, checks: Checks, source: str, since: float, seconds: float) -> None:
    """Check that `source` stays dropped for about `seconds` from `since`, then gets in."""
    time.sleep(max(0.0, since + seconds - EARLY - time.monotonic()))
    checks.expect(
        not lab.reaches_site(source),
        f"{source} is still dropped {seconds - EARLY:g} s after the trap hit",
    )
    deadline = since + seconds + LATE
    answered_after = None
    while time.monotonic() < deadline:
        attempt = time.monotonic()
        if lab.reaches_site(source):
            answered_after = attempt - since
            break
        time.sleep(0.1)
    if answered_after is None:
        checks.expect(False, f"{source} reaches the site again within {seconds + LATE:g} s")
    else:
        checks.expect(
            True,
            f"{source} reaches the site again {answered_after:.2f} s after the trap hit "
            f"(ban of {seconds:g} s)",
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--site", default="10.255.10.2")
    parser.add_argument("--http-port", type=int, default=80)
    parser.add_argument("--attacker", default="203.0.113.10")
    parser.add_argument("--benign", default="192.0.2.10")
    parser.add_argument("--allowlisted", default="198.51.100.53")
    parser.add_argument("--trap-ports", default="23,445,3389,5900", help="comma-separated")
    parser.add_argument("--tier1", type=float, help="tier 1 ban in seconds")
    parser.add_argument("--tier2", type=float, help="tier 2 ban in seconds")
    parser.add_argument(
        "--burst",
        type=int,
        metavar="N",
        help="only send N spoofed SYNs from the allowlisted address to each trap port",
    )
    arguments = parser.parse_args()
    if arguments.burst is None and (arguments.tier1 is None or arguments.tier2 is None):
        parser.error("--tier1 and --tier2 are required unless --burst is given")
    if arguments.burst is not None and arguments.burst < 1:
        parser.error("--burst takes a positive number")

    conf.verb = 0
    lab = Lab(arguments.site, arguments.http_port)
    checks = Checks()
    attacker, benign, allowlisted = arguments.attacker, arguments.benign, arguments.allowlisted
    trap_ports = [int(port) for port in arguments.trap_ports.split(",")]

    if arguments.burst is not None:
        for port in trap_ports:
            for _ in range(arguments.burst):
                lab.syn(allowlisted, port)
        print(f"sent  burst source={allowlisted} syns={arguments.burst * len(trap_ports)}")
        return 0

    def bystanders(moment: str) -> None:
        """Spoofed SYNs from the allowlisted address to every trap port, then HTTP from it
        and from the benign client."""
        for port in trap_ports:
            for _ in range(3):
                lab.syn(allowlisted, port)
        checks.expect(
            lab.reaches_site(allowlisted, PATIENT),
            f"{allowlisted} reaches the site after spoofed SYNs to trap ports ({moment})",
        )
        checks.expect(lab.reaches_site(benign, PATIENT), f"{benign} reaches the site ({moment})")

    def hit(number: int) -> float:
        """Trap hit `number` of the attacker, each on the next trap port in turn."""
        port = trap_ports[(number - 1) % len(trap_ports)]
        sent_at = lab.syn(attacker, port)
        since = time.monotonic()
        print(f"sent  hit={number} source={attacker} dport={port} epoch_ns={sent_at}")
        checks.expect(
            not lab.reaches_site(attacker),
            f"{attacker} is dropped on the HTTP port right after trap hit {number}",
        )
        return since

    checks.expect(
        lab.reaches_site(attacker, PATIENT), f"{attacker} reaches the site before any trap hit"
    )
    bystanders("before the attack")

    # First hit: tier 1.
    since = hit(1)
    banned_for(lab, checks, attacker, since, arguments.tier1)
    bystanders("after tier 1")

    # Second hit, after the first ban expired: tier 2. The bystanders carry on meanwhile.
    since = hit(2)
    while time.monotonic() < since + arguments.tier2 - EARLY - 6:
        time.sleep(5)
        bystanders(f"{time.monotonic() - since:.0f} s into tier 2")
    banned_for(lab, checks, attacker, since, arguments.tier2)

    # Third hit: tier 3, far too long to wait out. It must at least outlast tier 1; the
    # caller reads the real timeout from the kernel.
    since = hit(3)
    time.sleep(arguments.tier1 + 1)
    checks.expect(
        not lab.reaches_site(attacker),
        f"{attacker} is still dropped {arguments.tier1 + 1:g} s after trap hit 3, past tier 1",
    )
    bystanders("after tier 3")

    if checks.failures:
        print(f"FAIL  trapcheck: {checks.failures} check(s) failed")
        return 1
    print("ok    trapcheck: every check held")
    return 0


if __name__ == "__main__":
    sys.exit(main())
