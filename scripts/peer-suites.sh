#!/usr/bin/env bash
# peer-suites.sh — run the SDKs' peer suites on a network of public address space.
#
#   scripts/peer-suites.sh [go|python|ts ...]   run the named suites (default: all three)
#
# A peer suite is a test that needs a live peer: a server the SDK reaches through
# its normal guarded path, with the SSRF guard on and real TLS. No address on the
# test machine qualifies (the guard refuses loopback and every private range), so
# each suite runs in a container on a network scripts/peer-net.sh creates from
# public address space, at a static address in the upper half of its /24. The
# peer and the SDK under test run in that one container: the peer listens on the
# container's own address, under the name PEER_NAME, which a hosts entry maps to
# that address.
#
# Each run mints a test CA and one leaf, in a volume mounted read-only at
# /peer-tls (ca.pem, leaf.pem, leaf.key). The leaf names PEER_NAME as its one
# DNS name and no IP address, so a leg that checked the certificate against the
# address it dialled instead of the name it was given fails; each harness reads
# the name from the leaf. A suite trusts that CA only through its SDK's explicit
# trust parameter; no environment variable carries it.
#
# The suites select their peer tests explicitly and run nothing else, so the
# in-process runs never run them and never skip them: Go by the build tag
# `peernet` and the test-name prefix TestPeer (checked, see GO_PEER_COMMAND),
# Python by the pytest marker `peer`, TypeScript by the mode `peer` of
# sdk/ts/vitest.config.ts. Docker is required; without it this script fails.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PEER_NET="$ROOT/scripts/peer-net.sh"

# The name every suite's peer is served under; each container maps it to itself.
PEER_NAME="peer.fora.test"

# The pinned runner images, each a multi-architecture index digest.
GO_IMAGE="golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52"
# The uv image's tag names the uv .github/actions/setup-uv pins;
# sdk/python/tests/test_peer_network_addresses.py checks that the two agree.
PYTHON_IMAGE="ghcr.io/astral-sh/uv:0.12.11-python3.12-trixie-slim@sha256:5c3dfb9213dc91565ee6a14ad42ebaf2821d25f1d18ebcbaf70c65a2dbc4a8c7"
NODE_IMAGE="node:22.13.1-bookworm-slim@sha256:83fdfa2a4de32d7f8d79829ea259bd6a4821f8b2d123204ac467fbe3966450fc"

# Each suite's static host number, in the upper half of the /24 (see peer-net.sh).
host_of() {
    case "$1" in
        go) echo 200 ;;
        python) echo 201 ;;
        ts) echo 202 ;;
        *) return 1 ;;
    esac
}

# The caches every run of this checkout reuses, one set per checkout.
CACHE="fora-peer-$(printf '%s' "$ROOT" | cksum | cut -d' ' -f1)"

die() {
    echo "peer-suites: $*" >&2
    exit 1
}

command -v docker >/dev/null 2>&1 || die "docker is not installed; the peer suites need it (https://docs.docker.com/get-docker/)"
docker info >/dev/null 2>&1 || die "the Docker daemon is not reachable; start it and run again"

suites=("$@")
[ "${#suites[@]}" -gt 0 ] || suites=(go python ts)
for suite in "${suites[@]}"; do
    host_of "$suite" >/dev/null || die "unknown suite '$suite' (go, python or ts)"
done

NAME="fora-peer-$$-$RANDOM"
TLS_VOLUME="$NAME-tls"
cleanup() {
    "$PEER_NET" network-down "$NAME" || true
    docker volume rm "$TLS_VOLUME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

"$PEER_NET" prune "$ROOT"
PREFIX="$("$PEER_NET" network-up "$NAME")"

# The test CA and the peer's leaf, minted per run; neither outlives it.
docker volume create "$TLS_VOLUME" >/dev/null
docker run --rm -v "$TLS_VOLUME:/peer-tls" -w /peer-tls "$GO_IMAGE" sh -euc '
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
        -keyout ca.key -out ca.pem -subj "/CN=FORA peer suites test CA" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout leaf.key -out leaf.csr -subj "/CN=$1" 2>/dev/null
    printf "subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" \
        "$1" > leaf.ext
    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 \
        -extfile leaf.ext -out leaf.pem 2>/dev/null
    rm ca.key ca.srl leaf.csr leaf.ext
    chmod 0644 ca.pem leaf.pem leaf.key
' mint "$PEER_NAME"

# run_suite SUITE IMAGE COMMAND [docker-run-args...]
run_suite() {
    local suite="$1" image="$2" command="$3" address
    shift 3
    address="$PREFIX.$(host_of "$suite")"
    echo "==> peer suite: $suite at $address"
    docker run --rm --network "$NAME" --ip "$address" --add-host "$PEER_NAME:$address" \
        -v "$ROOT:/src" -v "$TLS_VOLUME:/peer-tls:ro" -w /src "$@" "$image" sh -euc "$command"
}

# The Go step's command. Before it runs the peer tests it checks every
# *_peer_test.go file: one the in-process build includes, one the peernet build
# leaves out (a misspelt or missing tag), or one that declares a test whose name
# does not start with TestPeer fails the step, because each would leave a peer
# test out of the peer run, or put it in the in-process run, without a failure.
# -count=1: every input of a peer test (the TLS volume, the hosts entry, the
# network) is outside the module, so a cached result would stand for a run that
# never happened.
GO_PEER_COMMAND='
built() {
    go list "$@" -f "{{range .TestGoFiles}}{{\$.Dir}}/{{.}} {{end}}{{range .XTestGoFiles}}{{\$.Dir}}/{{.}} {{end}}" \
        ./sdk/go/... | tr " " "\n" | grep "_peer_test\.go\$" | sort
}
all="$(find "$PWD/sdk/go" -name "*_peer_test.go" | sort)"
[ -n "$all" ] || { echo "peer-suites: no *_peer_test.go file under sdk/go" >&2; exit 1; }
inprocess="$(built)"
[ -z "$inprocess" ] || { echo "peer-suites: built without the peernet tag: $inprocess" >&2; exit 1; }
tagged="$(built -tags peernet)"
for f in $all; do
    printf "%s\n" "$tagged" | grep -qxF "$f" || { echo "peer-suites: the peernet build leaves out $f" >&2; exit 1; }
done
if grep -n "^func Test" $all | grep -v ":func TestPeer" >&2; then
    echo "peer-suites: the tests above, in peer test files, are not named TestPeer..." >&2
    exit 1
fi
go test -count=1 -tags peernet -run "^TestPeer" $(for f in $all; do dirname "$f"; done | sort -u)
'

failed=()
for suite in "${suites[@]}"; do
    case "$suite" in
        go)
            run_suite go "$GO_IMAGE" "$GO_PEER_COMMAND" \
                -v "$CACHE-go-mod:/go/pkg/mod" -v "$CACHE-go-build:/root/.cache/go-build" \
                || failed+=(go)
            ;;
        python)
            # --no-install-project: the SDK is read from the tree through PYTHONPATH,
            # so nothing is built into the mounted checkout.
            run_suite python "$PYTHON_IMAGE" '
                uv sync --project sdk/python --locked --extra test --no-install-project --quiet
                PYTHONPATH=gen/python:sdk/python /venv/bin/python -m pytest sdk/python/tests \
                    -m peer -q -p no:cacheprovider
            ' -e UV_PROJECT_ENVIRONMENT=/venv -v "$CACHE-uv:/root/.cache/uv" \
                || failed+=(python)
            ;;
        ts)
            # The container's own node_modules, so the checkout's (another platform's
            # binaries) is never read or overwritten.
            run_suite ts "$NODE_IMAGE" '
                npm ci --prefix sdk/ts --no-audit --no-fund --loglevel=error
                cd sdk/ts && npx vitest run --mode peer
            ' -v "$CACHE-ts-modules:/src/sdk/ts/node_modules" -v "$CACHE-npm:/root/.npm" \
                || failed+=(ts)
            ;;
    esac
done

if [ "${#failed[@]}" -gt 0 ]; then
    die "failed: ${failed[*]}"
fi
echo "==> peer suites passed: ${suites[*]}"
