#!/usr/bin/env bash
# Starts the lab, checks that the generator reaches the site on lab_wan and nothing beyond
# it, then tears everything down. Exits 0 only if every check holds and nothing is left
# behind.
#
# Usage: scripts/check.sh            (needs Docker Engine 28 or newer with Compose v2)
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

readonly SITE_WAN=10.255.10.2
readonly SITE_MGMT=10.255.20.2
readonly WAN_BRIDGE=10.255.10.1 # where Docker would put the host side of lab_wan
# The generator's "internet" identities, one per documentation range.
readonly IDENTITIES=(203.0.113.10 192.0.2.10 198.51.100.53)
readonly EXPECTED_ROUTES="10.255.10.0/24 192.0.2.0/24 198.51.100.0/24 203.0.113.0/24"

failures=0

pass() { printf 'ok    %s\n' "$1"; }
fail() {
    printf 'FAIL  %s\n' "$1"
    failures=$((failures + 1))
}

in_generator() { docker compose exec -T generator "$@"; }
in_site() { docker compose exec -T site "$@"; }

tear_down() { docker compose down --volumes --remove-orphans; }

# expect_reachable DESCRIPTION [CURL OPTION...] URL
expect_reachable() {
    local description=$1 body
    shift
    if body=$(in_generator curl --silent --show-error --fail --max-time 5 "$@" 2>&1) &&
        [[ $body == "ndlab site placeholder" ]]; then
        pass "$description"
    else
        fail "$description: ${body:-no answer}"
    fi
}

# expect_unreachable DESCRIPTION URL EXIT_CODES
# Passes only if curl itself reports one of EXIT_CODES: 7 "could not connect" (no route, or
# nobody answers ARP) or 28 "timed out" (the packet left and nothing came back). A broken
# stack or a missing container exits differently, so it cannot pass for isolation.
expect_unreachable() {
    local description=$1 url=$2 accepted=$3 status=0
    in_generator curl --silent --output /dev/null --max-time 5 "$url" || status=$?
    if [[ " $accepted " == *" $status "* ]]; then
        pass "$description (curl exit $status)"
    else
        fail "$description: curl exit $status, expected one of: $accepted"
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

docker compose up --build --wait --wait-timeout 120

# 1. The generator reaches the site on lab_wan, from its own address and as each identity.
expect_reachable "generator reaches site on lab_wan" \
    --retry 5 --retry-connrefused --retry-delay 1 "http://${SITE_WAN}/"
for identity in "${IDENTITIES[@]}"; do
    expect_reachable "generator reaches site as ${identity}" \
        --interface "$identity" "http://${SITE_WAN}/"
done

# 2. The generator has no route anywhere else: only lab_wan and its own identity ranges.
routes=$(in_generator ip -4 -o route show | awk '{print $1}' | sort | xargs)
if [[ $routes == "$EXPECTED_ROUTES" ]]; then
    pass "generator routes are exactly: ${routes}"
else
    fail "generator routes are '${routes}', expected '${EXPECTED_ROUTES}'"
fi
# Assigned first, so that a failing command stops the script instead of reading as "none".
ipv6_default=$(in_generator ip -6 route show default)
if [[ -z $ipv6_default ]]; then
    pass "generator has no IPv6 default route"
else
    fail "generator has an IPv6 default route"
fi

# 3. Attempts to leave the lab fail. Only documentation and lab addresses are tried.
# An "internet" address nobody holds is routed into the dummy interface and dies there.
expect_unreachable "unassigned 'internet' address goes nowhere" "http://203.0.113.254/" "28"
# No route at all: the kernel refuses before a packet is sent.
expect_unreachable "IPv6 documentation address has no route" "http://[2001:db8::1]/" "7"
expect_unreachable "site's lab_mgmt address has no route" "http://${SITE_MGMT}/" "7"
# The host side of the bridge would be on-link, where a closed port also gives exit 7, so
# the proof is that nothing answered ARP for it.
expect_unreachable "no connection to the Docker host on lab_wan" "http://${WAN_BRIDGE}/" "7 28"
neighbour=$(in_generator ip neigh show to "$WAN_BRIDGE")
if [[ $neighbour == *lladdr* ]]; then
    fail "something on lab_wan answers ARP for ${WAN_BRIDGE}: the Docker host is reachable"
else
    pass "nothing on lab_wan holds ${WAN_BRIDGE}: the Docker host is not on this network"
fi

# 4. The site does not forward between lab_wan and lab_mgmt.
if [[ $(in_site cat /proc/sys/net/ipv4/ip_forward) == 0 ]]; then
    pass "site does not forward packets"
else
    fail "site has IPv4 forwarding enabled"
fi

# 5. Tearing down leaves no container, network or volume behind.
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
