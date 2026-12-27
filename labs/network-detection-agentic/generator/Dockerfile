# The traffic generator (PLAN.md, steps 1 and 2). It holds the lab's "internet" identities
# and, for the edge ruleset check, scapy. Step 4 adds nmap, tcpreplay and the scenario runner.
# Multi-architecture index digest, resolved from the registry on 2026-12-23.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

RUN apt-get update \
    && apt-get install --yes --no-install-recommends curl iproute2 python3 python3-venv \
    && rm -rf /var/lib/apt/lists/*

# scapy from PyPI, pinned with hashes (requirements.txt is generated from requirements.in).
COPY requirements.txt /opt/generator/requirements.txt
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r /opt/generator/requirements.txt

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

COPY --chmod=0755 trapcheck.py /usr/local/bin/trapcheck
COPY --chmod=0755 entrypoint.sh /usr/local/bin/entrypoint

ENTRYPOINT ["/usr/local/bin/entrypoint"]
