# Placeholder for the traffic generator (PLAN.md, step 1). Step 4 adds nmap, scapy,
# tcpreplay and the scenario runner.
# Multi-architecture index digest, resolved from the registry on 2026-12-23.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

RUN apt-get update \
    && apt-get install --yes --no-install-recommends curl iproute2 \
    && rm -rf /var/lib/apt/lists/*

COPY --chmod=0755 entrypoint.sh /usr/local/bin/entrypoint

ENTRYPOINT ["/usr/local/bin/entrypoint"]
