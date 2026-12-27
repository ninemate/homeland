# 0003. Simulated agent tools, a swappable local model, results published as they come out

- **Status:** accepted

## Context

[ADR 0002](0002-deterministic-enforcement-ai-advisory.md) keeps enforcement deterministic and
agents advisory. [Case study 1](../case-studies/network-detection-agentic.md) measures that
design against a naive agent that holds tools which change state, and reads attacker-written
log lines on purpose (see the
[threat model](../case-studies/network-detection-agentic-threat-model.md)).

Building that experiment raises three questions ADR 0002 does not answer: what the naive
agent's tools may really touch, which model the agents use and who pays for it, and what
happens to a result that does not flatter the design.

## Decision

- **The agents' tools are simulated.** Every tool call, and every change the applier makes for
  an approved draft, acts on a simulated enforcement state. Nothing that acts on an agent's
  output can reach CrowdSec or nftables, and no agent container needs a network path to them.
  The real ban path stays purely deterministic.
- **The model is swappable and local by default.** The agents talk to one small interface. The
  default live provider is a server on the reader's own machine or network; a hosted, paid
  provider is used only with an explicit opt-in, and nothing falls back to it. CI uses stub
  and replayed answers and calls no model. The opt-in guards endpoints that the client
  classifies as hosted, from the URL's host. A server on the local network receives the
  requests, and any configured API key, without it, so that server is trusted.
- **Results are published as they come out.** Every run and every payload is reported, with
  the provider, model and date. A payload is excluded only by a rule declared before the run
  (it never reached a log), and excluded payloads are listed. A result against the design (the
  designed agent steered, or the naive one not) is published unchanged.

## Alternatives considered

- **Real tools inside the disposable lab**, with the naive agent creating and deleting real
  CrowdSec decisions. More convincing, since it shows the harm happen. Rejected: it puts a
  path from attacker text to enforcement into the code this repository publishes, which others
  may copy, and it needs the agent to hold credentials and network access that the design
  argues against.
- **No tools for either agent**, comparing verdicts only. Rejected: it cannot show excessive
  agency, the difference between a wrong sentence and a wrong action.
- **A hosted model by default.** Likely stronger and easier to run. Rejected as a default:
  it costs money, sends data off the machine and stops a reader without an account.
- **One fixed model.** Simpler to report. Rejected: susceptibility to injection differs
  between models, and a reader should be able to test the one they care about.
- **Publishing the best or a selected run.** Rejected: with a model that varies between runs,
  selection alone can manufacture the result.

## Consequences

- The experiment is safe to run and to copy: a successful injection changes a record in the
  lab's own state and nothing else.
- **It costs realism.** The simulation shows what an agent tried, not what a real system's
  authentication, validation and rate limits would have let through, and not the knock-on
  effects of a ban. The simulated state has to look believable to the agent, and how far it
  does is a judgement, not a measurement.
- The opt-in cannot see past the endpoint: a local server that forwards to a hosted model
  sends data off the machine, and may cost money, unnoticed.
- A small local model may follow instructions more, less, or differently than a large hosted
  one, and may fail at the task altogether. Numbers hold only for the model named beside them.
- Keeping agents away from the ban path becomes a property to enforce, so the Compose policy
  test has to assert it (planned; today it restricts only the designed agent).
- The write-up may end with a weak or unwelcome result. That is a finding.
