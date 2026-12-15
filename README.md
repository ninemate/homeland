# HOMELAND

A self-hosted, multi-site security platform built from open-source components, documented as
case studies with measured results.

HOMELAND is a personal lab and a public engineering portfolio. It explores how far a single
engineer can take ideas usually reserved for larger organisations: a private SD-WAN with
controlled internet exits (SASE-style), layered key recovery, immutable backups, detection as
code, and AI agents that assist operations without being trusted to act alone.

> **Everything here is synthetic.** Addresses, names, topologies and numbers come from
> documentation ranges and invented examples. No detail of a live system is published. See
> [docs/conventions/synthetic-data.md](docs/conventions/synthetic-data.md).

## Principles

- **Integrate before you build.** Mature open-source components first; custom code only as thin glue.
- **Reachability is not authority.** An overlay can route you somewhere; it never grants you the right to be there.
- **Deterministic enforcement, AI as an advisor.** Rule engines enforce, agents draft, humans approve.
- **If it isn't measured, it isn't done.** Every case study ends with numbers from a reproducible lab.

## Case studies

| # | Case study | Status |
|---|---|---|
| 1 | [Network detection an AI agent can safely read](docs/case-studies/network-detection-agentic.md) | in progress |
| 2 | Self-hosted SASE from open source | planned |
| 3 | Key recovery and immutable backup: the "site lost" game day | planned |
| 4 | Detection as code and vulnerability management | planned |

## Repository layout

```
docs/            documentation site (Zensical, mkdocs.yml-compatible): case studies, ADRs, conventions
labs/            reproducible, disposable labs (Docker Compose / containerlab)
.github/         CI: leak guard, docs build, Pages
```

## Running the docs locally

```sh
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-docs.txt
zensical serve
```

## Licence

Code: Apache-2.0 (LICENSE). Documentation: CC BY 4.0.
