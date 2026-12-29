# Architecture decision records

Short records of decisions: context, decision, consequences. A record is never rewritten; a
new one supersedes it.

| # | Decision | In one line | Status |
|---|---|---|---|
| [0001](0001-publish-synthetic-only.md) | Publish synthetic material only | written fresh for publication, with CI blocking leaks | accepted |
| [0002](0002-deterministic-enforcement-ai-advisory.md) | Deterministic enforcement; AI agents are advisory | rules ban, agents draft, a human approves | accepted |
| [0003](0003-simulated-tools-local-model-published-results.md) | Simulated agent tools, a swappable local model, results published as they come out | no agent action reaches the real ban path, and negative results stay in | accepted |
