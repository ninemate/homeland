#!/bin/sh
# Placeholder entrypoint of the protected host.
# Sends replies to the lab's "internet" ranges back to the generator, then answers HTTP on
# the lab_wan address only.
set -eu

for range in ${LAB_INTERNET_RANGES}; do
    ip route replace "${range}" via "${LAB_INTERNET_NEXT_HOP}"
done

exec busybox httpd -f -p "${LAB_WAN_ADDRESS}:80" -h /srv/placeholder
