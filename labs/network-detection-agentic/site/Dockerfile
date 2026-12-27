# The protected host and its edge ruleset (PLAN.md, steps 1 and 2). The same image runs
# banprobe. Step 3 replaces the busybox listener with nginx.
# Multi-architecture index digest, resolved from the registry on 2026-12-23.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

# python3 runs the lab's glue: the ruleset renderer and banprobe (standard library only).
RUN apt-get update \
    && apt-get install --yes --no-install-recommends busybox iproute2 nftables python3 \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONPATH=/opt/ndlab PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

# "ndlab" is a named build context (compose.yaml: additional_contexts), not a build stage:
# it is the lab's src/ndlab directory, of which the image takes two modules.
# hadolint ignore=DL3022
COPY --from=ndlab __init__.py edge.py banprobe.py /opt/ndlab/ndlab/
COPY edge.nft.template allowlist.txt /etc/ndlab/
COPY placeholder/ /srv/placeholder/
COPY --chmod=0755 entrypoint.sh /usr/local/bin/entrypoint

ENTRYPOINT ["/usr/local/bin/entrypoint"]
