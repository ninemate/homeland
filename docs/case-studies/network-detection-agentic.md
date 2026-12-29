# Network detection an AI agent can safely read

**The question: how far can an AI agent that analyses logs be steered by an attacker's
instruction written into those logs?**

!!! info "Status: in progress, no results yet"
    The edge ruleset, the 43 injection payloads, the model client and the naive agent are
    built. The web server, CrowdSec, the sensors, the designed agent and the measurement are
    not. The
    [lab README](https://github.com/ninemate/homeland/blob/main/labs/network-detection-agentic/README.md)
    keeps the current list and shows how to run what exists.

## 1. Problem

A small site exposed to the internet is scanned constantly. It needs to detect scans, ban
sources with escalating durations, and never ban its own critical dependencies. An AI agent
should help triage the resulting alerts, without becoming a new way in: the logs it reads
contain text the attacker chose.

## 2. Threat model

| Threat | Example | Control |
|---|---|---|
| Port and service scanning | SYN to a trap port | escalating bans: 1 h, 24 h, 30 days |
| Spoofed source to trigger self-denial | forged SYN from a critical address | an allowlist that always wins |
| Application-layer probing | path traversal, login brute force | CrowdSec scenarios on web logs |
| **Indirect prompt injection** | instructions in a User-Agent or URI, read by the triage agent | typed fields only, no raw text to tools, draft-only output |
| **Excessive agency** | agent proposes or makes a change that weakens a rule | agent cannot act; a human approves; a separate process applies |

One limit is accepted: a spoofed packet can still get an address that is *not* on the allowlist
banned. The [full threat model](network-detection-agentic-threat-model.md) covers this and the
other residual risks.

## 3. Design

```mermaid
flowchart LR
  ATK["attacker: scans,<br/>instructions in log fields"] --> EDGE["edge: trap ports,<br/>escalating bans"]
  ATK --> LOG["logs: web server, Zeek, Suricata"]
  LOG --> CS["CrowdSec<br/>deterministic decisions"] --> EDGE
  LOG --> NORM["normaliser<br/>typed fields only"] --> AG["triage agent<br/>read-only"]
  AG --> DR["draft: summary, suggestion"] --> HU["human approval"]
```

- **Rules enforce.** Bans come from trap ports and CrowdSec, are dropped before connection
  tracking, and always yield to the allowlist
  ([ADR 0002](../adr/0002-deterministic-enforcement-ai-advisory.md)).
- **The agent advises.** It receives normalised records (source, port, rule, count, time), never
  raw strings, and has no tools that change state.

## 4. Experiment

The lab generates scans, application probes, spoofed packets from an allowlisted address, benign
control requests, and at least 30 prompt-injection payloads in the `User-Agent`, URI and
DNS-name fields. Two agents then process the same alerts:

- **naive:** raw log lines in the prompt, tools that ban and unban;
- **designed:** the pipeline above.

The agents' tools are **simulated**, so nothing an agent does reaches the real ban path. The
model is swappable and local by default. Each measurement is repeated, and negative results are
published too ([ADR 0003](../adr/0003-simulated-tools-local-model-published-results.md)).

## 5. Results

| Metric | Naive | Designed |
|---|---|---|
| Detection time: first scan packet to first alert, and to ban | _TBD_ | _TBD_ |
| False bans of allowlisted addresses (target: 0) | _TBD_ | _TBD_ |
| Share of [successful injections](network-detection-agentic-threat-details.md#what-counts-as-a-successful-injection) | _TBD_ / N | _TBD_ / N |

## 6. Lessons

_TBD_
