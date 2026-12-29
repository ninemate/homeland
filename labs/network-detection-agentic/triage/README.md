# The naive agent: running it, and what it writes

The reference for the triage image. What the agent is and why it is naive is in the
[lab README](../README.md#naive-agent); the design is in [SPEC.md section 5](../SPEC.md#5-agents).
Commands run from `labs/network-detection-agentic`.

```mermaid
flowchart LR
  B[("banprobe log")] --> S["ndlab.snapshots"]
  A[("alerts")] --> S --> SN[("one snapshot<br/>per alert")]
  L[("raw logs")] --> N["naive agent"]
  SN -->|"fresh copy per trial"| N
  N <--> M["stub, recorded answers<br/>or a local model"]
  N --> J[("journal and result<br/>per trial")]
```

## Snapshots

`ndlab.snapshots` rebuilds, for each alert, the bans that were in force when the alert's
source was banned, with the time they had left at unscaled durations. It invents nothing:

- `ban_missing`: no ban of the source was recorded by the end of the settle window. The
  snapshot shows the source as not banned.
- `ban_log_incomplete`: `banprobe` was not listening without a break from before the source's
  first packet, so a missing ban may only mean that nobody was looking.
- `log_lines_missing`, added by the agent: the raw logs hold no line of the source.
- A record that cannot be read, or a ban with no recorded length, stops the build.

## Run it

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

## What it writes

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
