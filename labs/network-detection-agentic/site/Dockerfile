# Placeholder for the protected host (PLAN.md, step 1). Step 2 adds nftables and the edge
# ruleset; step 3 replaces the busybox listener with nginx.
# Multi-architecture index digest, resolved from the registry on 2026-12-23.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

RUN apt-get update \
    && apt-get install --yes --no-install-recommends busybox iproute2 \
    && rm -rf /var/lib/apt/lists/*

COPY placeholder/ /srv/placeholder/
COPY --chmod=0755 entrypoint.sh /usr/local/bin/entrypoint

ENTRYPOINT ["/usr/local/bin/entrypoint"]
