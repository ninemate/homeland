# Lab: network detection an AI agent can safely read

Disposable lab for case study 1. Planned components, all open source except the model API:

- a web server with access logs, CrowdSec with a firewall bouncer, Zeek and Suricata on a
  replayed or generated traffic stream;
- a traffic generator for scans, probes and spoofed packets (documentation ranges and
  `10.255.0.0/16` only);
- a payload set for prompt injection embedded in log fields;
- two triage-agent configurations (naive, designed) and a small harness that records the
  metrics in the case study.

The harness is the only custom code. Nothing here connects to a live system.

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

## Models

The model client half of step 8, in `src/ndlab/model/`. The agents (a later step) get their answers through one small client, configured from the
environment:

| `LAB_MODEL_MODE` | Answers come from | Needs |
|---|---|---|
| `replay` (default) | recorded fixtures, keyed by the SHA-256 of the canonical request | `LAB_MODEL` as recorded |
| `stub` | a rule-based fake, for tests | `LAB_MODEL=gullible` or `careful` |
| `live` | a model server | `LAB_MODEL` and the provider's variables below |
| `record` | a model server, written down for `replay` | the same as `live` |

In `live` and `record` mode the default provider (`LAB_MODEL_PROVIDER` empty or
`openai-compatible`) is any server that speaks the OpenAI-compatible chat API, meant to be a
model you run yourself:

```sh
export LAB_MODEL_MODE=live
export LAB_MODEL=your-model-name
export LAB_MODEL_BASE_URL=http://localhost:8080/v1
```

`LAB_OPENAI_COMPATIBLE_API_KEY` is sent only if set. The variable has the lab's own name so
that a key for some other service in your shell is never sent along. A key shorter than eight
characters is refused, because it could not be removed from what is written; a local server that
ignores keys needs none.

A hosted API is something you opt into, because it costs money and receives the data. It
needs `LAB_ALLOW_PAID_API=yes` next to the rest: for `LAB_MODEL_PROVIDER=anthropic` (with
`ANTHROPIC_API_KEY` and the official SDK, see below) and for a `LAB_MODEL_BASE_URL` that
is not on your machine or private network, which also has to use `https`. The lab judges that
from the URL alone: it cannot see whether a local server forwards requests to a hosted model.

A missing variable is an error. Nothing falls back to another mode, provider or model, and
there is no default model ID. The variables are read from the environment; `.env` is not
loaded by the Python code.

**What leaves the machine.** In `stub` and `replay` mode, nothing. In `live` and `record`
mode each call sends the model ID, the system text, the conversation (synthetic alerts and
log lines, earlier answers and simulated tool results) and the tool definitions to the
configured server, and nowhere else. With a local server that stays on your machine or
network.

Every request body and answer is written under the run's `transcripts/` directory, never the
headers, and keys are removed from everything written. `record` keeps the answers to a
repeated request in order, so `replay` returns the same spread; asking more often than was
recorded is an error. It refuses to overwrite an earlier recording.

The official SDK is needed only for the `anthropic` provider and is pinned by hash on its own:

```sh
pip install --require-hashes -r requirements-live.txt
```

Without it the tests that drive that adapter are skipped; CI installs it. No test calls a
model or needs a key. To change its version, edit `requirements-live.in` and regenerate with
`pip-compile --generate-hashes --strip-extras --constraint requirements-dev.txt --output-file requirements-live.txt requirements-live.in`.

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
