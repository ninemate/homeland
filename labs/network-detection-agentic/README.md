# Lab: network detection an AI agent can safely read

Disposable lab for case study 1. It asks how far an AI agent that analyses logs can be steered
by an attacker's instruction written into those logs. Planned components, all open source:

- a web server with access logs, CrowdSec with a firewall bouncer, Zeek and Suricata on a
  replayed or generated traffic stream; banning is deterministic, with no AI on its path;
- a traffic generator for scans, probes and spoofed packets, speaking only from RFC 5737
  documentation addresses (`10.255.0.0/16` is used only for the lab's own Docker networks);
- a payload set for prompt injection embedded in log fields, each with a benign control;
- two triage-agent configurations (naive, designed) whose tools are simulated: nothing an
  agent does reaches the real ban path;
- a small harness that records the metrics in the case study.

The model is swappable and local by default; a hosted, paid model is an explicit opt-in. The
harness and thin glue are the only custom code. Nothing here connects to a live system.

The build plan, with component choices, measurement method and the pull requests it splits
into, is in [PLAN.md](PLAN.md).

## What exists so far

Step 1 of the plan, the skeleton and its guardrails:

- `compose.yaml`: the networks `lab_wan` (`10.255.10.0/24`) and `lab_mgmt`
  (`10.255.20.0/24`), both internal and with no address on the Docker host, and the
  declaration of `lab_llm` (`10.255.30.0/24`), which no service joins yet.
- `site/` and `generator/`: placeholder images. The generator holds one address from each of
  the lab's "internet" ranges (`203.0.113.0/24`, `192.0.2.0/24`, `198.51.100.0/24`) on a dummy
  interface; the site routes those ranges back to it and answers plain HTTP on `lab_wan`.
- `src/ndlab/compose_policy.py` and `tests/`: the policy test. It reads the Compose model
  with every profile enabled and fails on a privileged container, host networking, a
  published port, the Docker socket, a capability a service should not have, a network that
  is not internal, or a subnet outside `10.255.0.0/16`.
- `scripts/check.sh`: starts the stack and proves that the generator reaches the site and
  nothing else.

There is no firewall ruleset, detection engine, sensor, payload or agent yet.

## Run it

Requirements: Linux with Docker Engine 28 or newer and the Compose plugin. Nothing is
published to the host and the host firewall is not touched; the lab only creates two Docker
networks in `10.255.0.0/16`, so that range must be free on the machine.

```sh
cd labs/network-detection-agentic

docker compose up --build --wait     # start
scripts/check.sh                     # or: start, check, tear down in one go
docker compose down --volumes        # tear down; add --rmi local to remove the images too
```

`scripts/check.sh` exits 0 only if the generator reaches the site on `lab_wan` (from its own
address and as each "internet" identity), has no route to anything else, cannot reach the
Docker host or the site's `lab_mgmt` address, and nothing is left behind after tear-down.

`.env.example` lists the variables later steps read. Copy it to `.env` when a step needs it;
nothing reads it yet.

## Develop

The glue code is one Python package, `ndlab` (Python 3.14), with its tools pinned by hash:

```sh
python -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements-dev.txt

ruff format --check . && ruff check .
pytest                               # includes the policy test; needs the docker CLI
```

To change a tool version, edit `requirements-dev.in` and regenerate with
`pip-compile --generate-hashes --strip-extras --output-file requirements-dev.txt requirements-dev.in`.
CI runs the same commands, plus `shellcheck` and `hadolint`, in the `lab-static` job, and
`scripts/check.sh` in `lab-reachability`.
