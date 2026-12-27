#!/bin/sh
# Entrypoint of the protected host.
# Sends replies to the lab's "internet" ranges back to the generator, loads the edge ruleset,
# and only then answers HTTP on the lab_wan address.
set -eu

for range in ${LAB_INTERNET_RANGES}; do
    ip route replace "${range}" via "${LAB_INTERNET_NEXT_HOP}"
done

# Render first, into a file: under "set -e" a failed render stops the container here. (In a
# pipe into nft, a renderer that failed and printed nothing would load an empty ruleset.)
# Then load the whole file in one transaction. If nft refuses it, nothing is loaded and the
# container stops before the listener starts, so the site is never up without its ruleset.
python3 -m ndlab.edge \
    --template /etc/ndlab/edge.nft.template \
    --allowlist /etc/ndlab/allowlist.txt \
    --scale "${LAB_TIME_SCALE}" >/run/ndlab-edge.nft
nft -f /run/ndlab-edge.nft

exec busybox httpd -f -p "${LAB_WAN_ADDRESS}:80" -h /srv/placeholder
