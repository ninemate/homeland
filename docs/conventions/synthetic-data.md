# Synthetic data conventions

Publishing the exact layout of a live network gives an attacker a map. Everything in this
repository is therefore synthetic, using ranges reserved for documentation.

| What | Use | Reference |
|---|---|---|
| Public IPv4 | `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | RFC 5737 |
| IPv6 | `2001:db8::/32` | RFC 3849 |
| AS numbers | `64496–64511`, `65536–65551` | RFC 5398 |
| Domains | `example.com`, `example.net`, `example.org`; `.test`, `.example`, `.invalid` | RFC 2606, RFC 6761 |
| Lab-internal IPv4 | `10.255.0.0/16` only | convention of this repository |
| Overlay range in examples | `100.80.0.0/16` | convention of this repository |

**Never published:** real addresses, hostnames, domains, user names, rule sets, topologies,
software versions of a live system, physical locations of keys or hardware, power or cost data
of a real home, and anything related to an employer or a client, anonymised or not.

**Enforcement:** CI runs gitleaks with the public rules in `.gitleaks.toml` (which reject any
RFC 1918 or CGNAT address outside the two ranges above) and with a private rule set held as a
CI secret. A finding blocks the build.
