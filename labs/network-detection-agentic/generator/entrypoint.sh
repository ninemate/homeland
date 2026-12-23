#!/bin/sh
# Placeholder entrypoint of the traffic generator.
# Puts the lab's "internet" identities on a dummy interface, so the generator can speak
# from documentation addresses that exist nowhere outside this container.
set -eu

ip link add inet0 type dummy
ip link set inet0 up
for address in ${LAB_INTERNET_ADDRESSES}; do
    ip addr add "${address}" dev inet0
done

exec sleep infinity
