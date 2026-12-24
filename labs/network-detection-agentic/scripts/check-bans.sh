#!/usr/bin/env bash
# Starts the lab and proves the edge ruleset: a trap hit bans for tier 1, repeats escalate
# to tiers 2 and 3, spoofed SYNs from an allowlisted address ban nobody, a benign client is
# never banned, a full set still drops, and banprobe timestamps every ban. Then tears
# everything down. Exits 0 only if every check holds and nothing is left behind.
#
# Usage: scripts/check-bans.sh       (needs Docker Engine 28 or newer with Compose v2)
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

# The check waits for bans to expire, so it cannot run at the default scale of 360, where
# tier 2 alone lasts 4 minutes. At 1800 the three tiers are 2 s, 48 s and 24 min: the whole
# tier 1 -> 2 -> 3 sequence takes about a minute, and tier 1 is still long enough to observe
# on a slow machine. (3600, the largest scale the renderer accepts, would leave tier 1 at 1 s.)
readonly SCALE=1800
export LAB_TIME_SCALE=$SCALE
readonly TIER1_S=$((3600 / SCALE)) TIER2_S=$((24 * 3600 / SCALE)) TIER3_S=$((30 * 24 * 3600 / SCALE))
# The same three, and the strike memory (90 days / 1800), as nft prints them.
readonly TIER1_NFT=2s TIER2_NFT=48s TIER3_NFT=24m MEMORY_NFT=1h12m

readonly TABLE=(inet ndlab_edge)
readonly ATTACKER=203.0.113.10
# For the IPv6 twin only: an attacker's address and one for the site, on the site's loopback.
readonly ATTACKER6=2001:db8:203::10 SITE6=2001:db8:10::2
readonly BENIGN=192.0.2.10
readonly ALLOWLISTED=(198.51.100.53 198.51.100.123)
readonly TRAP_PORTS="23, 445, 3389, 5900"
# Spoofed SYNs per trap port in the isolated burst from the allowlisted address.
readonly BURST=5
readonly BAN_SETS=(trap_ban trap_ban6 crowdsec_ban crowdsec_ban6)
readonly BAN_LOG=/evidence/banprobe/bans.jsonl

failures=0

pass() { printf 'ok    %s\n' "$1"; }
fail() {
    printf 'FAIL  %s\n' "$1"
    failures=$((failures + 1))
}
# expect DESCRIPTION COMMAND...: passes if the command succeeds.
expect() {
    local description=$1
    shift
    if "$@"; then pass "$description"; else fail "$description"; fi
}

in_generator() { docker compose exec -T generator "$@"; }
in_site() { docker compose exec -T site "$@"; }
in_banprobe() { docker compose exec -T banprobe "$@"; }

tear_down() { docker compose down --volumes --remove-orphans; }

# The rules of the one chain, one per line, without their counters.
chain_rules() {
    in_site nft list chain "${TABLE[@]}" prerouting |
        sed -E -e 's/ counter packets [0-9]+ bytes [0-9]+//' -e 's/^[[:space:]]+//' |
        grep -E ' (accept|drop)$'
}
# packets_counted RULE_PREFIX: the packet counter of the rule that starts with RULE_PREFIX.
packets_counted() {
    in_site nft list chain "${TABLE[@]}" prerouting |
        sed -n -E "s/^[[:space:]]*$1 counter packets ([0-9]+) .*/\1/p"
}
# set_holds SET TEXT: does the set's listing contain TEXT?
set_holds() {
    local listing
    listing=$(in_site nft list set "${TABLE[@]}" "$1") || return 1
    grep -qF -- "$2" <<<"$listing"
}

# expect_start_refused DESCRIPTION PATTERN [RUN OPTION...] -- [COMMAND...]
# Starts a throwaway site container that must stop by itself with an error matching
# PATTERN. A site that starts anyway would run until the timeout, which counts as failure.
expect_start_refused() {
    local description=$1 pattern=$2 output status=0
    shift 2
    local -a options=()
    while [[ $1 != -- ]]; do
        options+=("$1")
        shift
    done
    shift
    output=$(timeout 60 docker compose run --rm --no-deps "${options[@]}" site "$@" 2>&1) ||
        status=$?
    if ((status != 0 && status != 124)) && grep -qE -- "$pattern" <<<"$output"; then
        pass "$description (exit $status)"
    else
        fail "$description: exit $status, output: ${output:-none}"
    fi
}

# If the script stops early (the stack did not start, say), show why before cleaning up.
on_exit() {
    local status=$?
    if ((status != 0)); then
        docker compose ps --all || true
        docker compose logs --tail 50 || true
    fi
    tear_down
}
trap on_exit EXIT

docker compose build

# 1. The site fails closed: without a ruleset it does not start at all.
expect_start_refused "site refuses to start with LAB_TIME_SCALE=0" \
    'LAB_TIME_SCALE must be' -e LAB_TIME_SCALE=0 --
# An allowlist that passes the renderer and that nft itself rejects (overlapping entries).
expect_start_refused "site refuses to start when nft cannot load the ruleset" \
    'Error: .*interval' --entrypoint sh -- \
    -c 'echo 198.51.100.0/24 >>/etc/ndlab/allowlist.txt && exec /usr/local/bin/entrypoint'

# When a set is full, a SYN to a trap port is dropped all the same. The probe loads the
# ruleset with one-element sets in a throwaway container and prints its own ok / FAIL lines.
probe_status=0
probe=$(timeout 120 docker compose run --rm --no-deps -T --entrypoint sh site -s \
    <scripts/full-sets-probe.sh) || probe_status=$?
printf '%s\n' "$probe"
if ((probe_status == 0)) && grep -q '^ok ' <<<"$probe"; then
    pass "full sets: every check above held"
else
    fail "full sets: the probe exited with ${probe_status}: see its FAIL lines above"
fi

docker compose up --build --wait --wait-timeout 180

# 2. The ruleset the kernel holds: one table of ours, one base chain, the rules in order.
# Docker keeps a table of its own in every container's namespace ("ip nat", which sends DNS
# queries to its embedded resolver). It is not ours and drops nothing.
tables=$(in_site nft list tables | grep -vxF 'table ip nat' | xargs)
if [[ $tables == "table ${TABLE[*]}" ]]; then
    pass "the only table besides Docker's resolver NAT is: ${tables}"
else
    fail "tables are '${tables}', expected 'table ${TABLE[*]}'"
fi
table=$(in_site nft list table "${TABLE[@]}")
chains=$(grep -cE '^[[:space:]]*chain ' <<<"$table" || true)
hook=$(grep -E '^[[:space:]]*type .* hook ' <<<"$table" | xargs)
if [[ $chains == 1 && $hook == "type filter hook prerouting priority raw; policy accept;" ]]; then
    pass "one chain: ${hook}"
else
    fail "expected one chain at prerouting, raw priority; got ${chains} chain(s): ${hook}"
fi

mapfile -t rules < <(chain_rules)
readonly EXPECTED_HEAD=(
    "ip saddr @allowlist accept"
    "ip6 saddr @allowlist6 accept"
    "ip saddr @trap_ban drop"
    "ip6 saddr @trap_ban6 drop"
    "ip saddr @crowdsec_ban drop"
    "ip6 saddr @crowdsec_ban6 drop"
)
if [[ ${rules[0]:-} == "${EXPECTED_HEAD[0]}" && ${rules[1]:-} == "${EXPECTED_HEAD[1]}" ]]; then
    pass "the allowlist accept (IPv4, then IPv6) is the first rule of the chain"
else
    fail "the chain starts with '${rules[0]:-}', '${rules[1]:-}'"
fi
if [[ "${rules[*]:2:4}" == "${EXPECTED_HEAD[*]:2:4}" ]]; then
    pass "then the ban sets drop: trap_ban, crowdsec_ban, each with its IPv6 twin"
else
    fail "rules 3 to 6 are: ${rules[*]:2:4}"
fi
trap_rules=0
for rule in "${rules[@]:6:6}"; do
    [[ $rule == "tcp flags & (fin | syn | rst | ack) == syn tcp dport @trap_ports "*" meta nftrace set 1 drop" ]] &&
        trap_rules=$((trap_rules + 1))
done
ban_timeouts=$(printf '%s\n' "${rules[@]:6:6}" |
    grep -oE 'add @trap_ban6? \{ ip6? saddr timeout [0-9a-z]+' | awk '{print $NF}' | xargs)
expected_timeouts="$TIER3_NFT $TIER2_NFT $TIER1_NFT $TIER3_NFT $TIER2_NFT $TIER1_NFT"
if [[ $trap_rules == 6 && $ban_timeouts == "$expected_timeouts" ]]; then
    pass "then six trap rules; at scale ${SCALE} they ban for: ${ban_timeouts}"
else
    fail "${trap_rules} trap rules, ban timeouts '${ban_timeouts}'"
fi
readonly LAST_RULE="tcp flags & (fin | syn | rst | ack) == syn tcp dport @trap_ports drop"
if [[ ${#rules[@]} == 13 && ${rules[12]:-} == "$LAST_RULE" ]]; then
    pass "last, a SYN to a trap port is dropped even if no ban could be recorded"
else
    fail "${#rules[@]} rules, the last one: ${rules[-1]:-none}"
fi
memory=$(printf '%s\n' "${rules[@]:6:6}" |
    grep -oE '@strikes6? \{ ip6? saddr \. 0x0000000[12] timeout [0-9a-z]+' |
    awk '{print $NF}' | sort -u | xargs)
if [[ $memory == "$MEMORY_NFT" ]]; then
    pass "a strike is remembered for ${memory} (90 days / ${SCALE})"
else
    fail "strike memory is '${memory}', expected ${MEMORY_NFT}"
fi

for address in "${ALLOWLISTED[@]}"; do
    expect "allowlist holds ${address}" set_holds allowlist "$address"
done
expect "trap ports are: ${TRAP_PORTS}" set_holds trap_ports "elements = { ${TRAP_PORTS} }"

# banprobe is the only other service with NET_ADMIN in the site's namespace. Even it cannot
# change the allowlist: the set is constant.
for change in "add element ${TABLE[*]} allowlist { ${ATTACKER} }" \
    "delete element ${TABLE[*]} allowlist { ${ALLOWLISTED[0]} }"; do
    if in_banprobe nft "$change" 2>/dev/null; then
        fail "the kernel accepted: nft ${change}"
    else
        pass "the kernel refuses: nft ${change}"
    fi
done

# 3. Spoofed SYNs from the allowlisted address, on their own: a burst of known size to
# every trap port, with no other packet from that address in between. The allowlist rule
# must count exactly those packets, which shows that they arrived and where they left the
# chain. Only then HTTP from the same address, and a look at the sets.
burst_syns=$((BURST * 4))
allowlist_before=$(packets_counted "ip saddr @allowlist")
burst=$(in_generator trapcheck --site 10.255.10.2 --allowlisted "${ALLOWLISTED[0]}" \
    --trap-ports "${TRAP_PORTS//, /,}" --burst "$BURST")
allowlist_after=$(packets_counted "ip saddr @allowlist")
printf '%s\n' "$burst"
if [[ $burst == "sent  burst source=${ALLOWLISTED[0]} syns=${burst_syns}" ]] &&
    ((allowlist_after - allowlist_before == burst_syns)); then
    pass "the allowlist rule accepted exactly the ${burst_syns} spoofed SYNs from ${ALLOWLISTED[0]}, ${BURST} to each trap port"
else
    fail "the allowlist rule counted $((allowlist_after - allowlist_before)) packets for a burst of ${burst_syns} spoofed SYNs"
fi
found=""
for name in "${BAN_SETS[@]}" strikes strikes6; do
    if set_holds "$name" "${ALLOWLISTED[0]}"; then found+=" $name"; fi
done
if [[ -z $found ]]; then
    pass "after the burst ${ALLOWLISTED[0]} is in no ban set and has no strike"
else
    fail "after the burst ${ALLOWLISTED[0]} is in:${found}"
fi
expect "after the burst ${ALLOWLISTED[0]} still reaches the site" \
    in_generator curl --silent --fail --max-time 2 --output /dev/null \
    --interface "${ALLOWLISTED[0]}" http://10.255.10.2/

# 4. The sequence itself, as a client on the "internet" side sees it. trapcheck prints its
# own ok / FAIL lines.
trapcheck_status=0
trapcheck=$(in_generator trapcheck --site 10.255.10.2 --attacker "$ATTACKER" \
    --benign "$BENIGN" --allowlisted "${ALLOWLISTED[0]}" \
    --trap-ports "${TRAP_PORTS//, /,}" \
    --tier1 "$TIER1_S" --tier2 "$TIER2_S") || trapcheck_status=$?
printf '%s\n' "$trapcheck"
if ((trapcheck_status == 0)); then
    pass "trapcheck: every check above held"
else
    fail "trapcheck exited with ${trapcheck_status}: see its FAIL lines above"
fi

# 5. The banprobe log: every ban of the attacker, in order, each with a timestamp taken
# after the trap SYN left the generator and less than a second later.
ban_log=$(in_banprobe cat "$BAN_LOG")
attacker_bans=$(grep -F "\"address\": \"${ATTACKER}\"" <<<"$ban_log" || true)
logged=$(sed -n -E \
    's/.*"event": "add", "set": "trap_ban", .*"timeout_s": ([0-9.]+), "via": "packet-path".*/\1/p' \
    <<<"$attacker_bans" | xargs)
expected_logged="${TIER1_S}.0 ${TIER2_S}.0 ${TIER3_S}.0"
if [[ $logged == "$expected_logged" && $(grep -c . <<<"$attacker_bans") == 3 ]]; then
    pass "banprobe logged three bans of ${ATTACKER} in trap_ban, for ${logged} s"
else
    fail "banprobe logged bans of '${logged}' s for ${ATTACKER}, expected '${expected_logged}'"
fi
readonly TS_PATTERN='"ts": "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z", "epoch_ns": [0-9]{19},'
mapfile -t sent_ns < <(sed -n -E 's/^sent .* epoch_ns=([0-9]+)$/\1/p' <<<"$trapcheck")
mapfile -t logged_ns < <(sed -n -E 's/.*"epoch_ns": ([0-9]+),.*/\1/p' <<<"$attacker_bans")
for hit in 0 1 2; do
    line=$(sed -n "$((hit + 1))p" <<<"$attacker_bans")
    delay_us=$(((${logged_ns[hit]:-0} - ${sent_ns[hit]:-0}) / 1000))
    if grep -qE "$TS_PATTERN" <<<"$line" && ((delay_us >= 0 && delay_us < 1000000)); then
        pass "ban $((hit + 1)) has a timestamp, ${delay_us} µs after its trap SYN was sent"
    else
        fail "ban $((hit + 1)): timestamp missing or not within 1 s of the SYN: ${line:-no line}"
    fi
done
for address in "${ALLOWLISTED[@]}" "$BENIGN"; do
    if grep -qF "\"${address}\"" <<<"$ban_log"; then
        fail "the banprobe log mentions ${address}"
    else
        pass "the banprobe log never mentions ${address}"
    fi
done

# 6. What the kernel holds afterwards.
expect "trap_ban holds ${ATTACKER} for tier 3 (${TIER3_NFT})" \
    set_holds trap_ban "${ATTACKER} timeout ${TIER3_NFT} "
expect "strikes remembers the first hit of ${ATTACKER}" \
    set_holds strikes "${ATTACKER} . 0x00000001 timeout ${MEMORY_NFT} "
expect "strikes remembers the second hit of ${ATTACKER}" \
    set_holds strikes "${ATTACKER} . 0x00000002 timeout ${MEMORY_NFT} "
for address in "${ALLOWLISTED[@]}" "$BENIGN"; do
    found=""
    for name in "${BAN_SETS[@]}" strikes strikes6; do
        if set_holds "$name" "$address"; then found+=" $name"; fi
    done
    if [[ -z $found ]]; then
        pass "${address} is in no ban set and has no strike"
    else
        fail "${address} is in:${found}"
    fi
done
dropped_packets=$(packets_counted "ip saddr @trap_ban")
if ((dropped_packets > 0)); then
    pass "the trap_ban rule dropped ${dropped_packets} packets"
else
    fail "the trap_ban rule dropped no packet"
fi
unbanned_drops=$(packets_counted 'tcp flags .* tcp dport @trap_ports')
if [[ $unbanned_drops == 0 ]]; then
    pass "the last rule dropped nothing: every trap hit was banned"
else
    fail "the last rule dropped '${unbanned_drops}' SYNs to trap ports without a ban"
fi

# 7. The IPv6 twin. lab_wan carries no IPv6 (optional in PLAN.md), so the site's loopback
# gets two documentation addresses for this check, an attacker's and one of the site's own,
# and one connection attempt goes from the first to a trap port on the second.
if [[ $(in_site cat /proc/sys/net/ipv6/conf/lo/disable_ipv6 2>/dev/null || echo 1) == 0 ]]; then
    in_site ip -6 addr add "${ATTACKER6}/128" dev lo nodad
    in_site ip -6 addr add "${SITE6}/128" dev lo nodad
    in_site python3 -c '
import socket, sys
with socket.socket(socket.AF_INET6) as attempt:
    attempt.settimeout(0.3)
    attempt.bind((sys.argv[1], 0))
    try:
        attempt.connect((sys.argv[2], 23))
    except OSError:
        pass
' "$ATTACKER6" "$SITE6"
    expect "IPv6: trap_ban6 holds ${ATTACKER6} for tier 1 (${TIER1_NFT})" \
        set_holds trap_ban6 "${ATTACKER6} timeout ${TIER1_NFT} "
    expect "IPv6: the trap hit from ${ATTACKER6} is remembered in strikes6" \
        set_holds strikes6 "${ATTACKER6} . 0x00000001 timeout ${MEMORY_NFT} "
    ban_log6=$(in_banprobe cat "$BAN_LOG")
    if grep -qF \
        "\"set\": \"trap_ban6\", \"address\": \"${ATTACKER6}\", \"timeout_s\": ${TIER1_S}.0" \
        <<<"$ban_log6"; then
        pass "IPv6: banprobe logged ${ATTACKER6} in trap_ban6 for tier 1"
    else
        fail "IPv6: no banprobe record of ${ATTACKER6} in trap_ban6"
    fi
else
    printf 'skip  IPv6: disabled in the site container, so there is no packet to try the twin with\n'
fi

# 8. Tearing down leaves no container, network or volume behind.
trap - EXIT
tear_down
project=${COMPOSE_PROJECT_NAME:-ndlab}
leftovers=$(
    docker ps --all --quiet --filter "label=com.docker.compose.project=${project}"
    docker network ls --quiet --filter "label=com.docker.compose.project=${project}"
    docker volume ls --quiet --filter "label=com.docker.compose.project=${project}"
)
if [[ -z $leftovers ]]; then
    pass "nothing left behind after docker compose down --volumes"
else
    fail "left behind after tear-down: ${leftovers//$'\n'/ }"
fi

if ((failures > 0)); then
    printf '%d check(s) failed\n' "$failures"
    exit 1
fi
printf 'all checks passed\n'
