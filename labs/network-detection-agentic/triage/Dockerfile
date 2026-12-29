# The triage phase (PLAN.md, section 5): the naive agent, on Debian's Python and the standard
# library alone. It holds no network tool, no nft and no cscli, and no hosted provider's SDK.
# Multi-architecture index digest, resolved from the registry on 2026-12-23.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

RUN apt-get update \
    && apt-get install --yes --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONPATH=/opt/ndlab PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONUTF8=1

# "ndlab" is a named build context (compose.yaml: additional_contexts), not a build stage.
# edge.py and banprobe.py come along for the tier durations and the timestamp format.
# hadolint ignore=DL3022
COPY --from=ndlab \
    __init__.py banprobe.py edge.py naive_agent.py simstate.py snapshots.py verdict.py \
    /opt/ndlab/ndlab/
# hadolint ignore=DL3022
COPY --from=ndlab model/ /opt/ndlab/ndlab/model/

# Compose sets the user that owns the run directory; this is for anyone who does not.
USER 65534:65534
