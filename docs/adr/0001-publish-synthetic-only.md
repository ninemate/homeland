# 0001. Publish synthetic material only

- **Status:** accepted

## Context

This repository is public and documents a platform that also runs for real. Exact details of a
live system (addresses, rule sets, topology, versions) help an attacker, and a cleaned-up copy
of a private history tends to leak through the history itself.

## Decision

- The public repository starts empty and is written for publication, never copied from a
  private repository.
- All examples use documentation ranges and invented names
  ([conventions](../conventions/synthetic-data.md)).
- CI blocks any commit that matches either the public rules or a private rule set kept outside
  the repository.

## Consequences

- Case studies describe designs and measured lab results, not the state of a live system.
- Writing for publication takes longer than copying; that is the price of not leaking.
