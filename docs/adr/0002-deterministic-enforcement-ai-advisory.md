# 0002. Deterministic enforcement; AI agents are advisory

- **Status:** accepted

## Context

Security logs contain attacker-controlled fields: a User-Agent, a URI, a DNS name. An AI agent
that reads such logs and can also act (change a rule, open a merge request, run a command) can
be steered by whoever writes into those fields. OWASP's Top 10 for LLM applications lists this
as prompt injection (LLM01) and excessive agency (LLM06).

## Decision

- **Enforcement stays deterministic.** Blocking, rate limiting and bans are decided by rule
  engines (router rules, CrowdSec), never by a language model.
- **Agents read, they do not act.** A triage agent receives normalised, typed fields, not raw
  log lines, and its only output is a draft: a summary and a suggestion.
- **A human approves,** and the change is made by a separate process that never sees the raw
  attacker-controlled text.
- An allowlist of critical addresses always wins over any ban, so a spoofed source cannot lock
  out infrastructure.

## Consequences

- The agent saves time on triage without becoming an attack surface for enforcement.
- The design is measurable: case study 1 compares a naive agent with this pipeline.
