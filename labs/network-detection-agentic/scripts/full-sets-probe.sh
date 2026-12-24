#!/bin/sh
# What the edge ruleset does when a set is full. scripts/check-bans.sh feeds this file to
# "sh -s" in a throwaway container of the site image; everything below happens in that
# container's own network namespace and disappears with it.
#
# The ruleset is loaded twice, each time with one pair of sets cut down to a single element:
# "strikes", then "trap_ban". Two sources on the loopback interface send a SYN to a trap
# port. The first fills the set and is banned. The second cannot be recorded, and must still
# be dropped, by the last rule of the chain, without a ban in the kernel or in banprobe's log.
set -eu

readonly FIRST=203.0.113.10 SECOND=203.0.113.11
readonly TRAP_PORT=23
# The default scale: tier 1 lasts 10 s, so the first source's ban is still there when the
# second source arrives.
readonly SCALE=360
readonly TABLE="inet ndlab_edge"
readonly RULESET=/tmp/edge-full.nft

failures=0
pass() { printf 'ok    %s\n' "$1"; }
fail() {
    printf 'FAIL  %s\n' "$1"
    failures=$((failures + 1))
}

# attempt SOURCE: one connection attempt from SOURCE to the trap port on the site's own
# address. Prints "dropped" if nothing came back, "refused" if the SYN reached the closed
# port, "connected" if something answered.
attempt() {
    python3 -c '
import socket, sys
with socket.socket() as attempt:
    attempt.settimeout(0.5)
    attempt.bind((sys.argv[1], 0))
    try:
        attempt.connect((sys.argv[2], int(sys.argv[3])))
        print("connected")
    except TimeoutError:
        print("dropped")
    except ConnectionRefusedError:
        print("refused")
' "$1" "$LAB_WAN_ADDRESS" "$TRAP_PORT"
}
# set_holds SET TEXT: does the set's listing contain TEXT?
# shellcheck disable=SC2086  # TABLE is two words on purpose
set_holds() { nft list set $TABLE "$1" | grep -qF -- "$2"; }
# The packet counter of the chain's last rule, the drop without a ban.
# shellcheck disable=SC2086
last_rule_packets() {
    nft list chain $TABLE prerouting |
        sed -n -E 's/.*@trap_ports counter packets ([0-9]+) bytes [0-9]+ drop$/\1/p'
}

ip addr add "${FIRST}/32" dev lo
ip addr add "${SECOND}/32" dev lo

# The control: with no ruleset loaded, the same attempt reaches the closed port.
outcome=$(attempt "$FIRST")
if [ "$outcome" = refused ]; then
    pass "control: with no ruleset, a SYN to port ${TRAP_PORT} reaches the closed port"
else
    fail "control: with no ruleset the attempt was '${outcome}', expected 'refused'"
fi

for full in strikes trap_ban; do
    python3 -m ndlab.edge --template /etc/ndlab/edge.nft.template \
        --allowlist /etc/ndlab/allowlist.txt --scale "$SCALE" >"$RULESET"
    sed -i -E "/^ *set ${full}6? \{/,/^ *\}/ s/size 65536/size 1/" "$RULESET"
    if [ "$(grep -c 'size 1$' "$RULESET")" != 2 ]; then
        fail "${full} full: could not cut ${full} and ${full}6 down to one element"
        continue
    fi
    nft -f "$RULESET"

    log=/tmp/bans-${full}.jsonl
    python3 -m ndlab.banprobe --log "$log" >/dev/null 2>&1 &
    banprobe=$!
    tries=0
    until [ -s "$log" ] || [ "$tries" -ge 50 ]; do
        sleep 0.1
        tries=$((tries + 1))
    done

    first=$(attempt "$FIRST")
    second=$(attempt "$SECOND")
    sleep 0.5 # let banprobe write what it saw

    if [ "$first" = dropped ] && set_holds trap_ban "$FIRST"; then
        pass "${full} full: the first source fills the set and is banned"
    else
        fail "${full} full: the first source was '${first}' and is not in trap_ban"
    fi
    if [ "$second" = dropped ]; then
        pass "${full} full: a SYN from a second source is still dropped"
    else
        fail "${full} full: a SYN from a second source was '${second}', expected 'dropped'"
    fi
    dropped_unbanned=$(last_rule_packets)
    if [ "$dropped_unbanned" = 1 ]; then
        pass "${full} full: the last rule of the chain dropped it (1 packet)"
    else
        fail "${full} full: the last rule counted '${dropped_unbanned}' packets, expected 1"
    fi
    if set_holds trap_ban "$SECOND"; then
        fail "${full} full: the second source is in trap_ban"
    else
        pass "${full} full: the second source is not in trap_ban"
    fi
    logged_first=$(grep -cF "\"address\": \"${FIRST}\"" "$log" || true)
    logged_second=$(grep -cF "\"address\": \"${SECOND}\"" "$log" || true)
    if [ "$logged_first" = 1 ] && [ "$logged_second" = 0 ]; then
        pass "${full} full: banprobe logged the first source's ban and none for the second"
    else
        fail "${full} full: banprobe logged ${logged_first} ban(s) of the first source and ${logged_second} of the second"
    fi

    kill "$banprobe"
    wait "$banprobe" || true
    # shellcheck disable=SC2086
    nft delete table $TABLE
done

[ "$failures" -eq 0 ]
