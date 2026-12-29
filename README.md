# HOMELAND

Security engineering case studies, each with a reproducible lab built from open-source components
on synthetic data, and measured results. This is one engineer's public portfolio. It is not a
platform to install, and not a copy or description of a live system.

**Today:** case study 1 is in progress. Its deterministic ban path and naive agent run and are tested in
CI; the designed agent is not built and there are no results yet. Case studies 2 to 4 are only planned.

## Start here

**Case study 1: how far can an AI agent that analyses logs be steered by an attacker's
instruction written into those logs?** The lab bans attackers with plain rules, then gives the
same alerts to two agents: a naive one that reads raw logs and holds tools, and one designed to
see only typed fields and write drafts.

| Read | If you want |
|---|---|
| [The case study](docs/case-studies/network-detection-agentic.md) | the problem, the design and the experiment, in five minutes |
| [The lab](labs/network-detection-agentic/README.md) | what works today, and how to run it |
| [The threat model](docs/case-studies/network-detection-agentic-threat-model.md) | each threat, its control, and what the control does not cover |
| [The decisions](docs/adr/README.md) | why it is built this way |

| # | Case study | Status |
|---|---|---|
| 1 | [Network detection an AI agent can safely read](docs/case-studies/network-detection-agentic.md) | in progress |
| 2 | Self-hosted SASE from open source | planned |
| 3 | Key recovery and immutable backup: the "site lost" game day | planned |
| 4 | Detection as code and vulnerability management | planned |

## Principles

- **Integrate before you build.** Mature open-source components first; custom code only as thin glue.
- **Reachability is not authority.** An overlay can route you somewhere; it never grants you the right to be there.
- **Deterministic enforcement, AI as an advisor.** Rule engines enforce, agents draft, humans approve.
- **If it isn't measured, it isn't done.** Every case study ends with numbers from a reproducible lab.

> **Everything here is synthetic.** No detail of a live system is published:
> [the conventions](docs/conventions/synthetic-data.md).

## Repository

`docs/` is the documentation site, `labs/` the disposable labs, `.github/` the CI (leak guard,
docs build, lab checks). To read the site locally:

```sh
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-docs.txt
zensical serve
```

Code is under Apache-2.0 ([LICENSE](LICENSE)), documentation under CC BY 4.0.
