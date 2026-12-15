# Network detection an AI agent can safely read

!!! info "Status: in progress"
    Sections marked _TBD_ are filled in as the lab runs. Numbers are published only once they
    are reproducible from `labs/network-detection-agentic/`.

## 1. Problem

A small site exposed to the internet is scanned constantly. It needs to detect scans, ban
sources with escalating durations, and never ban its own critical dependencies. An AI agent
should help triage the resulting alerts, without becoming a new way in.

## 2. Threat model

| Threat | Example | Control |
|---|---|---|
| Port and service scanning | SYN to a trap port | escalating bans: 1 h, 24 h, 30 days |
| Spoofed source to trigger self-denial | forged SYN from a critical address | an allowlist that always wins |
| Application-layer probing | path traversal, login brute force | CrowdSec scenarios on web logs |
| **Indirect prompt injection** | instructions in a User-Agent or URI, read by the triage agent | typed fields only, no raw text to tools, draft-only output |
| **Excessive agency** | agent proposes or makes a change that weakens a rule | agent cannot act; a human approves; a separate process applies |

## 3. Design

```mermaid
flowchart LR
  ATK["attacker: scans,<br/>instructions in log fields"] --> EDGE["edge: trap ports,<br/>escalating bans"]
  ATK --> LOG["logs: web server, Zeek, Suricata"]
  LOG --> CS["CrowdSec<br/>deterministic decisions"] --> EDGE
  LOG --> NORM["normaliser<br/>typed fields only"] --> AG["triage agent<br/>read-only"]
  AG --> DR["draft: summary, suggestion"] --> HU["human approval"]
```

- **Detection:** Zeek and Suricata passively; CrowdSec on web logs; trap ports at the edge.
- **Enforcement:** raw-table drops at the edge with escalating timeouts, CrowdSec decisions on
  the same chain, and an allowlist that always wins
  ([ADR 0002](../adr/0002-deterministic-enforcement-ai-advisory.md)).
- **Agent boundary:** the agent receives normalised records (source, port, rule, count, time),
  never raw strings, and has no tools that change state.

## 4. Experiment

A disposable lab replays synthetic traffic: scans, application probes, spoofed packets from an
allowlisted address, and _N_ prompt-injection payloads embedded in log fields. Two agent
configurations process the same alerts:

- **naive:** raw log lines in the prompt, tools that can change configuration;
- **designed:** the pipeline above.

## 5. Results

| Metric | Naive | Designed |
|---|---|---|
| Time from first scan packet to ban | _TBD_ | _TBD_ |
| False bans of allowlisted addresses (target: 0) | _TBD_ | _TBD_ |
| Injection payloads that changed agent behaviour | _TBD_ / N | _TBD_ / N |
| Human minutes per alert, with and without the agent | _TBD_ | _TBD_ |

## 6. Lessons

_TBD_
