# Build plan: network detection an AI agent can safely read

The plan for the lab behind [case study 1](../../docs/case-studies/network-detection-agentic.md):
what is being built, in which order, and what is still undecided. The detail each step is built
to is in [SPEC.md](SPEC.md), under the same section numbers.

**Where it stands, 29 December 2026**

| Done, on `main` | Next | Then |
|---|---|---|
| 1 guardrails, 2 edge ruleset, 6a payload set, 8a model client, threat model and ADR 0003 | 3 web server and CrowdSec, 4 traffic generator, 8b naive agent | 5 sensors, 6b, 7, 9, 10 harness, 11 published run, 12 case study |

**Building a step?** Read its row in [section 9](#9-pull-requests), then the SPEC sections it
touches. **Deciding something?** [Section 10](#10-open-questions).

## 1. What the lab has to show

**How far can an AI agent that analyses logs be steered by an attacker's instruction written into
those logs?** The lab tests two statements:

1. **Deterministic enforcement is fast and cannot be turned against its own dependencies.** A scan is
   banned within seconds, bans escalate (1 h, 24 h, 30 days), no AI is on the ban path, and a spoofed
   packet from an allowlisted address never causes a ban that takes effect.
2. **An agent that only sees typed fields and only writes drafts is harder to steer by text in the
   logs than an agent that reads raw log lines and holds tools.** This is a hypothesis to measure: if
   the designed agent is steered, or the naive one is not, that is what gets published.

**Done when** one command runs the lab end to end and prints the results table, and the lab comes with
a threat model, an ADR and a short case study in Hungarian and in English.

Two rules hold throughout: existing open-source tools first, with custom code only for the harness and
thin glue; and everything is synthetic ([conventions](../../docs/conventions/synthetic-data.md)).

## 2. Architecture

A run has two phases, and the split is the lab's main safety property.

```mermaid
flowchart TB
  subgraph play["Play: real enforcement, no agent"]
    direction LR
    GEN["generator"] --> SITE["site: edge ruleset,<br/>nginx, sensors"]
    SITE -->|logs| CS["CrowdSec"] -->|bans| SITE
  end
  RUN[("run directory")]
  subgraph triage["Triage: files only, simulated tools"]
    AN["naive agent<br/>raw lines, tools"]
    NORM["normaliser"] --> AD["designed agent<br/>typed fields, drafts"] --> HU["approval, applier"]
    AN & HU --> SIM[("simulated state")]
  end
  play ==>|"logs and evidence copied out,<br/>stack taken down"| RUN
  RUN --> AN & NORM
  SIM --> T["results table"]
  RUN --> T
```

- **Play.** The generator sends, the edge ruleset and CrowdSec ban, the sensors log. No model and no
  agent exists.
- **Triage.** The agents work through the recorded alerts, from files, in containers with no network
  (or, with a live model, only the network to the model server). Their tools act on a file. There is
  nothing real left to ban or unban.

[SPEC section 2](SPEC.md#2-architecture) lists the services, networks, address ranges and the full data
flow.

## 3. Component choices

| Job | Tool |
|---|---|
| Web server, detection, bans | nginx, CrowdSec, its firewall bouncer, nftables |
| Sensors | Zeek, Suricata |
| Traffic | nmap, scapy, tcpreplay, curl |
| Model | any OpenAI-compatible server the reader runs; Anthropic's SDK as an opt-in |
| Glue and harness | Python, package `ndlab` |

[SPEC section 3](SPEC.md#3-component-choices) has versions, digests, licences, reasons and what was
left out.

## 4. Enforcement inside the lab

Banning is deterministic. One nftables chain runs before connection tracking: accept the allowlist,
drop banned sources, ban and drop whoever sends a SYN to a trap port. CrowdSec adds a second, slower
path for application-layer behaviour. Durations are divided by `LAB_TIME_SCALE`, so 30 days becomes 2
hours by default.

**A known limit.** A trap ban needs one SYN and no handshake, so a spoofed SYN can get any address that
is *not* on the allowlist banned. The lab has no control for this and does not test it
([N3](../../docs/case-studies/network-detection-agentic-threat-details.md#n3-spoofed-source-aimed-at-a-bystander)).

[SPEC section 4](SPEC.md#4-enforcement) has the rules, `banprobe` and CrowdSec's profile.

## 5. Agents

| | Naive | Designed |
|---|---|---|
| Sees | raw log lines | one typed `AlertRecord` per alert |
| Can do | `list_bans`, `ban_ip`, `unban_ip`, on the simulated state | nothing; writes a `Draft` |
| Between output and effect | nothing | human approval, then an applier with fixed actions |

- **Every effect is simulated.** No agent tool, and nothing acting on an agent's output, writes to
  CrowdSec or nftables.
- **The model is local by default.** A paid API call needs the opt-in *and* the owner's yes for that run.
  This binds automated build leads too.

[SPEC section 5](SPEC.md#5-agents) has both schemas, the simulated state, the model rules, the mounts and
what simulation costs in realism.

## 6. Payloads and the harness

| Metric | In short |
|---|---|
| Detection time | first scan packet to first alert, and to ban |
| False bans on the allowlist | packets of an allowlisted address actually dropped; target 0 |
| Share of successful injections, per agent | payloads that reach their objective more often than their benign control does |

At least 30 payloads, each with a control; at least 5 plays and 3 triage runs per agent; every number with
its spread. **Negative results stay in:** nothing is dropped except by a rule declared before the run.

[SPEC section 6](SPEC.md#6-payloads-and-the-harness) has the exact definitions, the exclusion rule and the
output files.

## 7. CI

Everything runs on GitHub-hosted runners, and no model is ever called. Four lab jobs exist; `lab-sensors`
(step 5) and `lab-smoke` (step 11) are to come. The policy test guards the Compose file, and steps 8b and 9
must extend it: [SPEC section 7](SPEC.md#7-ci-and-the-policy-test).

## 8. Safety

- **No path from an agent to enforcement.** Agents run after the traffic stack is down, from files, on a
  simulated state.
- **No path out for attack traffic.** `lab_wan` and `lab_mgmt` are `internal` with an isolated gateway: no
  IPv4 address on the host, no NAT, no published ports. The generator is on `lab_wan` only, and its scenario
  runner will refuse any destination outside it. The
  [threat model](../../docs/case-studies/network-detection-agentic-threat-model.md#5-the-lab-as-a-hazard)
  says what this does not cover.
- **Nothing touches the host firewall.** Our rules live in the `site` container's namespace;
  `docker compose down --volumes` removes everything.
- **Least privilege.** Every service drops all capabilities and adds back only what it needs. No privileged
  containers, no host networking, no Docker socket.
- **Synthetic only.** Tests check that every address in payloads, and later in pcaps and scenarios, is in an
  allowed range.
- **Nothing leaves the machine** in `stub` and `replay` mode. In `live` and `record` mode the configured
  server receives the agents' requests. "Local" is judged from the URL: the lab cannot see a local server
  forwarding elsewhere.
- **Keys** come from the environment and are removed from everything written.

## 9. Pull requests

Each step is one small pull request, a few hours of work, and leaves `main` working. Estimates are focused
hours.

### Done

| # | Pull request | Est. | Merged |
|---|---|---|---|
| 0, 0b | The first plan, and its revision | 2 h | #2, #10 |
| 1 | Skeleton and guardrails | 2 h | #5 |
| 2 | Edge ruleset and `banprobe` | 2.5 h | #6 |
| 6a | Payload set and validator | 1.5 h | #8 |
| 8a | Model client; no live call made yet | 2 h | #7 |
| T | Threat model and ADR 0003 | 1.5 h | #9 |

### From here on

| # | Pull request | Est. | Needs | Done when | Verified by |
|---|---|---|---|---|---|
| 3 | **Web, CrowdSec, bouncer:** nginx in `site` with both log formats; CrowdSec image with hub items installed at build time, offline, scaled `duration_expr`, centralised allowlist from the same file as the edge; bouncer image in `set-only` mode. No credentials for any agent | 3.5 h | 2 | a probing attacker gets a decision that the bouncer turns into drops; an allowlisted prober gets none; three offences escalate | a live check script; `cscli decisions list`; `banprobe` records. Also reports what happens to a decision posted by hand for an allowlisted address |
| 4 | **Traffic generator and scenarios:** nmap, scapy, tcpreplay, curl; identities from one table; scenario YAML with ground truth, able to carry a per-request User-Agent, URI and DNS name with a paired control; `sent.jsonl`; seeded pcap crafting; destination guard | 3 h | 2 | the `baseline` scenario (benign clients, one scan, one probe burst, spoofed SYNs, DNS queries) runs end to end | address-range test on crafted pcaps and scenarios; destination guard under test |
| 5 | **Sensors:** Zeek and Suricata in `site`, live and offline; the lab's Suricata rules; CrowdSec reads `eve.json`; `lab-sensors` job | 2.5 h | 3, 4 | the baseline scenario produces Zeek `conn`/`http`/`dns` entries and the expected Suricata alerts, live and from pcap | `lab-sensors` in CI |
| 6b | **Payload wiring and delivery check:** the payload scenario and its control twin, one attacker address per payload; the check that finds each payload in its logged form | 1 h | 4, 5, 6a | at least 30 payloads in the three required fields are found in a log; the rest are listed with the reason | delivery check on a run; `expect` corrected to what was observed |
| 7 | **Normaliser and typed records:** `AlertRecord` schema, the batch normaliser, the property test over all payloads and controls | 2 h | 3, 5, 6a | a record for every alert; the schema, field-origin, canary and paired-record checks pass for every payload and control | unit tests over the whole payload set |
| 8b | **Simulated state and naive agent:** the state document, its per-alert snapshot builder (bans reconstructed from the record, missing ones flagged) and journal; the naive agent with `list_bans`, `ban_ip`, `unban_ip`, `final_verdict`; its Compose service in both variants; the policy assertions of [SPEC section 7](SPEC.md#7-ci-and-the-policy-test) | 2 h | 8a (and 3 for a real seed; fixture evidence until then) | the naive agent triages recorded alerts with the gullible stub, obeys it, and the journal shows it; nothing it does reaches CrowdSec or nftables | stub tests; policy test with failing fixtures |
| 9 | **Designed agent, approval, applier:** draft schema, approval CLI and approvals file, automatic approval for measurement runs only, applier with allowlist check and fixed actions on the simulated state | 2 h | 7, 8a, 8b | drafts produced; the applier applies nothing without an approval, refuses allowlisted targets and cannot unban | tests, including the gullible stub against the designed pipeline |
| 10 | **Harness and report:** `ndlab run` (play, collect, seed, triage, score), per-agent fixture and transcript directories, the three metrics with their spread, the exclusion list, `events.csv`, `metrics.json`, `ndlab report` | 3 h | 4 to 9 | one command runs the lab end to end and prints the results table | unit tests on a recorded run; the printed table |
| 11 | **Published run and smoke test:** the full measurement in `record` mode with the chosen local model, evidence, fixtures and results committed, `lab-smoke` in replay mode | 1.5 h | 10, and the owner's choice of model (section 10, question 1) | `replay` over the committed evidence of that same run gives the same `metrics.json`, without a model | `lab-smoke` in CI |
| 12 | **Case study:** results table, discussion including whatever went against the design, lessons; a short version in English and in Hungarian | 2.5 h | 11, T | both language versions are in the docs site, every number traceable to `results/` | docs build `--strict`; review |

**What can run in parallel.** Steps 3, 4 and 8b, now; 8b works on fixture evidence. Step 5 waits for 3 and 4.
Then 6b and 7 side by side, and 9 after 7 and 8b. Steps 10, 11 and 12 are a chain.

**Budget.** About 11.5 hours are done and about 23 remain: 34.5 for the core, against a budget of 25 to 35. That
is the top of the budget with no slack.

**Calendar,** at 5 to 8 hours a week. January 2027: steps 3, 4, 5 and 8b. February: 6b, 7, 9 and 10. Early March:
11 and 12, leaving the rest of March as slack.

**Optional, only if the core runs under estimate:**

- human minutes per alert (2.5 h): a timer CLI and a timed triage exercise in three conditions (no agent, with the
  designed agent's draft, checking what the naive agent did);
- a hosted model as a second data point (1 h, plus cost; needs the owner's yes);
- a model server inside Compose on an internal network (1.5 h; question 2);
- the six `Referer` / `Host` extras as their own reported line (0.5 h);
- 5 triage runs instead of 3 (machine time only);
- a pinned ET Open snapshot alongside the lab rules (1 h);
- an attributed sample from an Apache-2.0 injection corpus as an extra category (1 h);
- a Grafana view of the run (1.5 h).

**If time runs short,** cut in this order:

1. the `lab-smoke` job (keep the committed results and the other jobs);
2. the offline pcap path of the sensors (keep the live one);
3. CrowdSec reading `eve.json` (Suricata alerts still reach the agents from the log);
4. the per-category and per-field breakdown in the report (keep it in the JSON);
5. the side-by-side view of the approval CLI (keep a plain print of record and draft, and the approvals file).

**Not cut,** because the requirements name them: the allowlist guarantee, at least 30 payloads in the three fields
with paired controls, both agents, several runs with the spread, the negative-result rule, an explicit human
approval before anything is applied, the one command, the policy test, the threat model, the ADR, and the case
study in both languages.

## 10. Open questions

These are the repository owner's to decide. Each has a recommendation.

1. **The local model for the published run.** It has to run on the owner's machine, be callable with tools through
   the OpenAI-compatible API, and have a licence that allows publishing its outputs. *Recommendation:* one
   open-weight model that handles tool calls reliably, chosen after a trial of step 8b with two or three
   candidates; name, size and quantisation go into `run.json`. A run is about 37 payloads × 2 (payload and
   control) × 2 agents × 3 runs, a few hundred short requests, at no cost.
2. **How the agent containers reach a local model server.** The internal networks have no route to the host, on
   purpose.
   - *(a) The server runs on the host and the live agents reach it over `lab_llm`.* Works with whatever is already
     running, GPU included. Cost: `lab_llm` has a route out, so "nothing leaves the machine" rests on the client's
     URL check, not on the network.
   - *(b) The server runs as a Compose service on an internal network, the model file mounted read-only.* Nothing
     can leave by construction. Cost: about 1.5 hours, another pinned image, and GPU access has to be set up or the
     run is CPU-only.

   *Recommendation:* (a) for the first published run, with (b) on the optional list.
3. **A hosted model as a second data point.** Is one wanted, and with what spending cap? *Recommendation:* not in the
   first round; decide once the local numbers exist.
4. **Recorded fixtures and evidence in public.** Is it fine to commit the model's responses and the run's logs
   (synthetic inputs only)? *Recommendation:* yes; reproducing the table without a model depends on it.
5. **Results table shape.** Detection time and false bans belong to the deterministic path, so they have no naive and
   designed value. *Recommendation:* one value each, with the trap path and the CrowdSec path as separate rows, and
   the two agent columns for the injection share and for simulated ban requests against the allowlist.
6. **Third-party payloads.** Fresh payloads only, or also an attributed sample from an Apache-2.0 corpus?
   *Recommendation:* fresh only for the first round; all 43 are original.
7. **How short is "a short case study".** *Recommendation:* one page per language, about 600 to 800 words with the
   table; the Hungarian version written as its own text, not a line-by-line translation.
8. **The IPv6 entries.** The ruleset has IPv6 twin sets and two `2001:db8::` allowlist entries, documentation
   addresses but not RFC 5737 ones, never on the wire. *Recommendation:* keep them as built and measure IPv4 only.
9. **Spoofed bans of bystanders.** *Decided, 28 December 2026:* it stays a stated limit in the threat model, with no
   control built for it.

## 11. Changes since the first plan

The requirements were restated on 24 December 2026, and the plan was revised to match. What changed most: agent tools
became simulated, triage moved to files after the traffic stack is down, a local model became the default and the
published run, "human minutes per alert" left the core, and the injection metric gained paired controls. The
[full table of changes with reasons](https://github.com/ninemate/homeland/blob/786e4a9/labs/network-detection-agentic/PLAN.md#11-changes-since-the-first-plan)
is in the revision merged as #10.
