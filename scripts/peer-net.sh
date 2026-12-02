#!/usr/bin/env bash
# peer-net.sh — the Docker network the SDKs' peer suites run on.
#
#   scripts/peer-net.sh network-up   <name>     create the network (idempotent); prints its /24 prefix
#   scripts/peer-net.sh network-down <name>     remove it (no-op when absent)
#   scripts/peer-net.sh prefix       <name>     print the /24 prefix of an existing network
#   scripts/peer-net.sh prune        <workdir>  remove this checkout's networks no container uses
#
# A peer suite runs a test peer and the SDK under test on an address the SDK's SSRF
# guard passes for real: the guard stays on, the peer serves real TLS, and the SDK
# reaches it through its normal guarded path. The guard refuses every private,
# shared, loopback, documentation and benchmarking range, so neither a loopback
# listener nor a network on one of Docker's own (private) pools can serve as such
# a peer. network-up therefore takes a /24 from STACK_BLOCK, a /16 of public
# address space: it starts at a random /24 and walks the block, and Docker's
# refusal of an overlapping subnet keeps two networks on one daemon apart.
# Docker's own automatic assignment is confined to the lower half of the /24
# (--ip-range .0/25). The static addresses scripts/peer-suites.sh gives its
# containers all sit in the upper half, so no container started without one can
# be handed one of them.
#
# The block is allocated, routed public space the suites never need to reach:
# inside the network, the real hosts of the /24 in use are hidden. 30.0.0.0/8 is
# announced by AS749 (US DoD Network Information Center). The Python suite reads
# the block, --subnet and --ip-range below, and peer-suites.sh's static hosts, and
# checks every host of every /24 against the Python SDK's classifier
# (sdk/python/tests/test_peer_network_addresses.py). Before it serves, each peer
# harness checks its own address and every other address of its /16 through its
# SDK's own address check: the classifier in Python and TypeScript, the guard's
# dialer in Go, whose classifier is unexported. A change of block, or of any SDK's
# blocked ranges, then fails every run rather than the run whose /24 it happens to
# cover.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# The /16 every network's /24 comes from: 256 networks per daemon. See the header.
STACK_BLOCK="30.64"

# Marks every network this script creates, so prune touches nothing else.
STACK_LABEL="fora.peer.network"
WORKDIR_LABEL="fora.peer.workdir"

die() {
    echo "peer-net: $*" >&2
    exit 1
}

usage() {
    sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
}

network_exists() {
    docker network inspect "$1" >/dev/null 2>&1
}

# The first IPv4 subnet of network $1.
ipv4_subnet() {
    docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$1" \
        | tr ' ' '\n' | grep -m1 -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$' || true
}

# The /24 prefix (three octets) of network $1, or nothing when it does not exist.
net_prefix() {
    local subnet
    network_exists "$1" || return 0
    subnet="$(ipv4_subnet "$1")"
    [ -n "$subnet" ] || die "network $1 has no IPv4 subnet"
    printf '%s\n' "${subnet%.*/*}"
}

network_up() {
    local name="$1" start step base out
    if network_exists "$name"; then
        net_prefix "$name"
        return 0
    fi
    start=$((RANDOM % 256))
    for step in $(seq 0 255); do
        base="$STACK_BLOCK.$(((start + step) % 256))"
        if out="$(docker network create \
            --subnet "$base.0/24" --ip-range "$base.0/25" \
            --label "$STACK_LABEL=$name" \
            --label "$WORKDIR_LABEL=$ROOT" \
            "$name" 2>&1)"; then
            printf '%s\n' "$base"
            return 0
        fi
        # A concurrent network-up of the same name took it: success.
        if network_exists "$name"; then
            net_prefix "$name"
            return 0
        fi
        # Another network holds this /24: try the next. Any other refusal is real.
        case "$out" in
            *overlap*) continue ;;
            *) die "could not create network $name on $base.0/24: $out" ;;
        esac
    done
    die "every /24 of $STACK_BLOCK.0.0/16 is taken; remove stale networks (scripts/peer-net.sh prune <workdir>)"
}

network_down() {
    if network_exists "$1"; then
        docker network rm "$1" >/dev/null
    fi
}

# Networks this checkout created that no container is attached to: what a killed
# run leaves behind. Another checkout's networks, and any network in use, stay.
prune() {
    local workdir="$1" net
    for net in $(docker network ls -q --filter "label=$WORKDIR_LABEL=$workdir"); do
        if [ -z "$(docker network inspect -f '{{range .Containers}}x{{end}}' "$net")" ]; then
            docker network rm "$net" >/dev/null 2>&1 || true
        fi
    done
}

[ "$#" -eq 2 ] || usage
cmd="$1" target="$2"
case "$target" in
    "" | -*) die "a network name (or, for prune, a directory) is required" ;;
esac

case "$cmd" in
    network-up) network_up "$target" ;;
    network-down) network_down "$target" ;;
    prefix) net_prefix "$target" ;;
    prune) prune "$target" ;;
    *) usage ;;
esac
