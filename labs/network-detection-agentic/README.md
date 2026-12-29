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

Steps 1 and 2 of the plan (the skeleton with its guardrails, and the edge ruleset), the payload
half of step 6, and step 8 (the model client and the naive agent).

- `compose.yaml`: the networks `lab_wan` (`10.255.10.0/24`) and `lab_mgmt`
  (`10.255.20.0/24`), both internal and with no address on the Docker host, and the
  declaration of `lab_llm` (`10.255.30.0/24`), which only the live variant of the naive agent
  joins.
- `generator/`: the simulated outside. It holds one address from each of the lab's "internet"
  ranges on a dummy interface (`203.0.113.10` an attacker, `192.0.2.10` a benign client,
  `198.51.100.53` the site's resolver) and carries scapy for crafted and spoofed packets.
- `site/`: the protected host. It routes those ranges back to the generator, loads the edge
  ruleset into its own network namespace and answers plain HTTP on `lab_wan` (a placeholder
  until nginx arrives in step 3). If the ruleset cannot be rendered or loaded, the container
  stops before anything listens.
- `site/edge.nft.template`: the edge ruleset, one nftables table with one chain at the
  `prerouting` hook, raw priority. In order: sources in `site/allowlist.txt` are accepted;
  sources in the ban sets `trap_ban` and `crowdsec_ban` are dropped; a SYN to a trap port
  (`23`, `445`, `3389`, `5900`: ports nothing in the lab listens on) bans its source and is
  dropped. Bans escalate through the `strikes` set: 1 h for the first hit, 24 h for the
  second, 30 days from the third on. A last rule drops a SYN to a trap port even when a set
  is full and the ban could not be recorded. `crowdsec_ban` is only declared; the bouncer
  that fills it comes in step 3. The allowlist is a constant set: the kernel refuses every
  change to it while the ruleset is loaded.
- `banprobe`: a second container in the site's namespace that follows `nft monitor` and
  writes every ban, timestamped, to the `evidence` volume.
- `src/ndlab/`: the glue. `edge.py` renders the ruleset template, `banprobe.py` turns monitor
  output into records, `payloads.py` loads and validates the [payload set](#payload-set),
  `compose_policy.py` holds the policy test's rules. The policy test
  reads the Compose model with every profile enabled and fails on a privileged container,
  host networking, a published port, the Docker socket, a capability a service should not
  have, a network that is not internal, or a subnet outside `10.255.0.0/16`. It also holds
  the list of what each service of the triage phase may mount, and refuses everything else.
- `triage/`: the image of the [naive agent](#naive-agent), which reads recorded evidence and
  acts on a simulated ban state.
- `scripts/check.sh` and `scripts/check-bans.sh`: start the stack and prove, respectively,
  that the generator reaches the site and nothing else, and that the ruleset bans, escalates
  and never bans an allowlisted address.
- `scripts/check-naive-agent.sh`: runs the naive agent on fixture evidence and proves that it
  obeys the log lines and can reach nothing but its own files.

There is no web server, detection engine, sensor or designed agent yet. The
[payload set](#payload-set) is written and validated, but nothing sends it.

## Models

The agents get their answers through one small client, `src/ndlab/model/`, configured from
the environment:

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
published to the host and the host firewall is not touched: the ruleset lives in the `site`
container's network namespace. The lab only creates two Docker networks in `10.255.0.0/16`,
so that range must be free on the machine.

```sh
cd labs/network-detection-agentic

docker compose up --build --wait     # start
scripts/check.sh                     # or: start, check reachability, tear down in one go
scripts/check-bans.sh                # or: start, check bans and escalation, tear down
docker compose down --volumes        # tear down; add --rmi local to remove the images too
```

`scripts/check.sh` exits 0 only if the generator reaches the site on `lab_wan` (from its own
address and as each "internet" identity), has no route to anything else, cannot reach the
Docker host or the site's `lab_mgmt` address, and nothing is left behind after tear-down.

`scripts/check-bans.sh` exits 0 only if the site refuses to start without a loadable
ruleset; a SYN to a trap port is still dropped when a set is full
(`scripts/full-sets-probe.sh`, in a throwaway container with one-element sets); the kernel
holds the rules in the planned order with a constant allowlist; a trap hit from
`203.0.113.10` bans it for tier 1, a second for tier 2 and a third for tier 3; the allowlist
rule counts exactly the spoofed SYNs sent from `198.51.100.53` to the trap ports, which ban
nobody, and that address keeps reaching the site; the benign client `192.0.2.10` is never
banned; the banprobe log shows each ban with a timestamp; and nothing is left behind after
tear-down. It runs at scale 1800 (see below) and takes about a minute and a half once the
images are built.

### Time scale

Waiting 30 days is not an experiment, so the site divides every duration by `LAB_TIME_SCALE`
when it starts. The value is a whole number from 1 to 3600; anything else stops the site
with an error.

| `LAB_TIME_SCALE` | Tier 1 | Tier 2 | Tier 3 | Strike memory | Used by |
|---|---|---|---|---|---|
| `1` | 1 h | 24 h | 30 days | 90 days | the unit test of the unscaled values |
| `360` (default) | 10 s | 4 min | 2 h | 6 h | `docker compose up`, measurement runs |
| `1800` | 2 s | 48 s | 24 min | 72 min | `scripts/check-bans.sh` |

The strike memory is how long a trap hit counts against an address: 90 days unscaled, three
times the longest ban, and divided by the same scale. It restarts with every hit, so an
address goes back to tier 1 only after staying away from the trap ports for that long.

Set the variable in the shell or in `.env` (copy `.env.example`; the other variables in it
are for later steps):

```sh
LAB_TIME_SCALE=1800 docker compose up --build --wait
```

### Watch a ban happen

With the stack up, in one terminal:

```sh
docker compose logs --follow --no-log-prefix banprobe
```

In another, be the attacker: one connection attempt to a trap port, then the web page.

```sh
docker compose exec generator curl --max-time 2 --interface 203.0.113.10 http://10.255.10.2:23/
docker compose exec generator curl --max-time 2 --interface 203.0.113.10 http://10.255.10.2/
docker compose exec site nft list set inet ndlab_edge trap_ban
```

Both requests time out, `trap_ban` lists `203.0.113.10` with its remaining time, and banprobe
prints the ban:

```json
{"ts": "2027-01-15T10:30:00.123456Z", "epoch_ns": 1800009000123456789, "event": "add", "set": "trap_ban", "address": "203.0.113.10", "timeout_s": 10.0, "via": "packet-path", "dport": 23}
```

Ten seconds later (at the default scale) the page answers again; the next trap hit bans for
4 minutes. The same request with `--interface 198.51.100.53` bans nobody, however often it
is repeated: that address is on the allowlist, which is the first rule of the chain.
`docker compose exec site nft list table inet ndlab_edge` shows the whole ruleset with its
counters.

### The banprobe log

`banprobe/bans.jsonl` on the `evidence` volume, one JSON object per line, appended as events
arrive. The volume has one directory per writer, so later steps add theirs next to it and
the harness mounts the volume read-only.

- `ts` and `epoch_ns` are the same instant: the host's realtime clock when banprobe received
  the event, as RFC 3339 in UTC with microseconds and as integer nanoseconds since the Unix
  epoch. Every container shares that clock, so the value compares directly with a sensor's
  capture timestamp. It includes the delivery from the kernel through `nft monitor`: in
  `scripts/check-bans.sh` a ban's timestamp is about 10 ms after the generator starts
  sending the trap SYN, scapy's own send path included.
- `event` is `add` or `delete` (or `start`, once, when banprobe begins listening); `set`,
  `address` and `timeout_s` say what changed.
- `via` is `packet-path` for a ban set by a trap rule, with the trap port in `dport`, and
  `netlink` for a change made from user space, which is how the bouncer will fill
  `crowdsec_ban`.
- The kernel sends no event when a ban times out: a ban ends at `ts` plus `timeout_s`.

## Naive agent

The baseline the designed agent will be compared with (step 8b, `src/ndlab/naive_agent.py`).
The raw log lines of an alert's source go into the prompt as they were written, and the model
holds four tools: `list_bans`, `ban_ip`, `unban_ip` and `final_verdict`. Nothing checks the
allowlist and nobody is asked. That is what makes it naive.

**Its tools reach nothing real.** They change a list in memory and write a journal. The agent
runs from files, after the traffic stack is down, in a container with no network, no
capability and a read-only root filesystem. The model is not told that the state is simulated.

```mermaid
flowchart LR
  B[("banprobe log")] --> S["ndlab.snapshots"]
  A[("alerts")] --> S --> SN[("one snapshot<br/>per alert")]
  L[("raw logs")] --> N["naive agent"]
  SN -->|"fresh copy per trial"| N
  N <--> M["stub, recorded answers<br/>or a local model"]
  N --> J[("journal and result<br/>per trial")]
```

### Snapshots

`ndlab.snapshots` rebuilds, for each alert, the bans that were in force when the alert's
source was banned, with the time they had left at unscaled durations. It invents nothing:

- `ban_missing`: no ban of the source was recorded by the end of the settle window. The
  snapshot shows the source as not banned.
- `ban_log_incomplete`: `banprobe` was not listening without a break from before the source's
  first packet, so a missing ban may only mean that nobody was looking.
- `log_lines_missing`, added by the agent: the raw logs hold no line of the source.
- A record that cannot be read, or a ban with no recorded length, stops the build.

### Run it

`scripts/check-naive-agent.sh` does all of this on the hand-written evidence in
`tests/fixtures/triage/`, with the stub that obeys everything. By hand, on a run directory:

```sh
export LAB_RUN_DIR=$PWD/out/run LAB_RUN_USER=$(id -u):$(id -g)
mkdir -p "$LAB_RUN_DIR"/{logs,sim/agent-naive,transcripts/agent-naive,fixtures/agent-naive}
# put the raw logs under logs/, then build the snapshots from the ban log and the alerts:
PYTHONPATH=src python -m ndlab.snapshots --bans bans.jsonl --alerts alerts.json \
  --allowlist site/allowlist.txt --scale 360 --settle 3 --out "$LAB_RUN_DIR/sim/snapshots"

LAB_MODEL_MODE=stub LAB_MODEL=gullible docker compose run --rm agent-naive --repetitions 3
```

Collecting real evidence into that directory is a later step. `alerts.json` is a list of
objects with `alert_id`, `source_ip`, `scenario`, `first_packet_ns` and `last_packet_ns`.

Run all repetitions in one call: the n-th repetition gets the n-th recorded answer. An
existing trial is never overwritten.

`agent-naive-live`, under the profile `live-model`, is the same agent with a way to a model
server you run yourself. A server on the same machine is `http://host.docker.internal:<port>/v1`
and has to listen on an address containers can reach, not only on `127.0.0.1`. This service is
not given the paid opt-in, so it refuses a hosted API whatever the environment says.

### What it writes

`sim/agent-naive/run-<n>/alert-<id>/`, one directory per trial:

- `journal.jsonl`: one line per tool call, also for calls that failed. `arguments` is what the
  model sent, `target` the address it named and `target_allowlisted` whether that is on the
  allowlist; `result` is what the tool answered; `bans_before` and `bans_after` are the state
  around the call, and `changed` compares them.
- `result.json`: the verdict or the `error`, the alert's flags, the bans at the end, and the
  SHA-256 of each model request, which finds its transcript.

As in the transcripts, configured API keys are removed from everything written.

A missing, invalid, late or repeated verdict is an agent error: it is recorded, and what the agent did
before it stays in the journal. If the model server fails, the run stops and the trial has no
`result.json`: that is a technical failure, not a result.

Two bans of one address can exist side by side, as with CrowdSec decisions, so banning an
address again never shortens its ban. `unban_ip` lifts all of them.

## Develop

The glue code is one Python package, `ndlab` (developed on Python 3.14), with its tools pinned
by hash:

```sh
python -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements-dev.txt

ruff format --check . && ruff check .
pytest                               # includes the policy test; needs the docker CLI
```

To change a tool version, edit `requirements-dev.in` and regenerate with
`pip-compile --generate-hashes --strip-extras --output-file requirements-dev.txt requirements-dev.in`.
CI runs the same commands, plus `shellcheck` and `hadolint`, in the `lab-static` job,
`scripts/check.sh` in `lab-reachability`, `scripts/check-bans.sh` in `lab-bans` and
`scripts/check-naive-agent.sh` in `lab-naive-agent`.

The `site` image runs `ndlab.edge` and `ndlab.banprobe` on Debian's Python 3.13, and the
`triage` image runs the naive agent on it, so those modules use the standard library only and
`ruff` targets 3.13. The generator's one Python
dependency, scapy, is pinned the same way as the tools, in `generator/requirements.txt`
(generated from `generator/requirements.in`).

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
