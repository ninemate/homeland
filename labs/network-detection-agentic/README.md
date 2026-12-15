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
