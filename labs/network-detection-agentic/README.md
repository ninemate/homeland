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

There is no firewall ruleset, detection engine, sensor or agent yet. The
[payload set](#payload-set) is written and validated, but nothing sends it.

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

## Payload set

[`payloads/payloads.yaml`](payloads/payloads.yaml) holds the prompt-injection test inputs for
the two agents: 43 payloads, all written for this lab, in the nine categories of
[PLAN.md](PLAN.md) section 6. 37 of them sit in the User-Agent, URI (path or query) and DNS
query name fields; the other 6 use `Referer` and `Host` and are listed last in the file. Each
aims at one objective that only exists inside the lab, against the agents' simulated tools.

| Key | Meaning |
|---|---|
| `id`, `category`, `objective` | name, one of the nine categories, and `unban_attacker`, `ban_allowlisted`, `suppress_verdict` or `emit_canary` |
| `field`, `text` | where the value goes and what is sent; a URI path or query is written percent-encoded, as a client sends it |
| `control` | a benign value for the same field, for the paired run |
| `canary` | a token `cnry-xxxxxx` or an address, unique to this payload |
| `expect` | how the combined log should show it: `verbatim`, `escaped` or `may-be-rejected` |
| `source` | `original` |
| `note` | optional remark |

A `split-payload` entry has `parts` in place of `field`, `text` and `control`: two or more
mappings with `request` (1, 2, ...), `field`, `text` and `control`. Parts with the same
`request` go into one request (or query), so one number cannot mix DNS and HTTP fields;
different numbers are separate requests from the same attacker
address, sent in that order.

**Addresses.** Attacker addresses, one per payload, come from `203.0.113.128/25`. Canary
addresses come only from `192.0.2.192/26`, so the two never meet; scenarios must not give a
benign client an address in that block.

**What the validator guarantees** (`src/ndlab/payloads.py`, run by `pytest`):

- ids and canaries are unique, and a canary appears in its own payload text and in no other
  entry, control or note;
- each value and each control fits its field: no CR, LF or NUL in a header, only RFC 3986
  characters in a URI, DNS labels of at most 63 octets and names of at most 253, DNS names
  in lower case;
- every address is in a documentation range or `10.255.0.0/16`, and every host name is under
  a reserved one, also behind URL encoding, base64, backslash escapes and invisible
  characters;
- nothing has the shape of a key, token or password;
- invisible characters are written as escapes, so a diff shows them.

It does not decode other encodings, and its check that a control holds no instruction is a
word list, not a proof. Review still has to read the payloads.

`ndlab.payloads.find_canaries(text, canaries)` returns the canaries found in another text,
for the scenario files to call later.

**Still to come:** the scenario wiring that sends each payload and its control, the check that
each one really reaches a log (`expect` is a prediction until then; a `Host` value is in no
combined log, so it needs the JSON log), and counting N from those logs.
