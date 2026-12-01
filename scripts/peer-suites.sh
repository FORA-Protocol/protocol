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
# /peer-tls (ca.pem, leaf.pem, leaf.key), and puts the CA in capath/ under the
# name OpenSSL looks a root up by (openssl rehash), for a trust parameter whose
# roots are a directory. The leaf names PEER_NAME as its one
# DNS name and no IP address, so a leg that checked the certificate against the
# address it dialled instead of the name it was given fails; each harness reads
# the name from the leaf. A suite trusts that CA only through its SDK's explicit
# trust parameter; no environment variable carries it.
#
# No transport an SDK builds takes a proxy from the environment. Each suite's test
# process runs under `proxied`: every variable of PROXY_VARIABLES names port
# PROXY_PORT of the container's own address, where the suite's harness listens and
# requires that no connection arrives (and NODE_USE_ENV_PROXY=1 makes Node honour
# them, so a leg that fell back to the global fetch would be proxied). The mint step
# writes PROXY_PORT and the variables' names into /peer-tls/proxy.json, the channel
# the leaf and the test CA come through: each harness reads the port and the names
# from it, listens on its own address at that port, and reads no environment, so the
# list is written here alone. The install steps run without the variables, so a
# package manager is never pointed at that listener.
#
# The suites select their peer tests explicitly and run nothing else, so the
# in-process runs never run them and never skip them: Go by the build tag
# `peernet`, the file name *_peer_test.go and the test-name prefix TestPeer
# (checked, see GO_PEER_COMMAND),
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
# Node honours NODE_USE_ENV_PROXY from 22.21 on; an older Node ignores it, and the
# TypeScript suite's proxy check would then hold whatever the SDK did.
NODE_IMAGE="node:22.21.1-bookworm-slim@sha256:25b3eb23a00590b7499f2a2ce939322727fcce1b15fdd69754fcd09536a3ae2c"

# Each suite's static host number, in the upper half of the /24 (see peer-net.sh).
host_of() {
    case "$1" in
        go) echo 200 ;;
        python) echo 201 ;;
        ts) echo 202 ;;
        *) return 1 ;;
    esac
}

# The port of the container's own address the proxy variables name (see the header).
PROXY_PORT=3128

# The proxy variables a suite's test process gets, each naming the container's own
# address at PROXY_PORT: every one that Go's http.ProxyFromEnvironment, httpx or Node
# under NODE_USE_ENV_PROXY reads.
PROXY_VARIABLES="HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy"

# proxied_for ADDRESS prints the shell function proxied, which runs its arguments with
# every variable of PROXY_VARIABLES set to http://ADDRESS:PROXY_PORT. The subshell
# keeps them off the commands that follow.
proxied_for() {
    local variable exports=""
    for variable in $PROXY_VARIABLES; do
        exports="$exports export $variable=http://$1:$PROXY_PORT;"
    done
    printf 'proxied() ( %s exec "$@" )\n' "$exports"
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
    mkdir capath
    cp ca.pem capath/ca.pem
    openssl rehash capath
    chmod 0644 ca.pem leaf.pem leaf.key capath/ca.pem
    chmod 0755 capath
    shift
    printf "{\"port\": %s, \"variables\": [" "$1" > proxy.json
    shift
    first=1
    for variable in "$@"; do
        [ "$first" = 1 ] || printf ", " >> proxy.json
        printf "\"%s\"" "$variable" >> proxy.json
        first=0
    done
    printf "]}\n" >> proxy.json
    chmod 0644 proxy.json
' mint "$PEER_NAME" "$PROXY_PORT" $PROXY_VARIABLES

# run_suite SUITE IMAGE COMMAND [docker-run-args...]
run_suite() {
    local suite="$1" image="$2" command="$3" address
    shift 3
    address="$PREFIX.$(host_of "$suite")"
    echo "==> peer suite: $suite at $address"
    docker run --rm --network "$NAME" --ip "$address" --add-host "$PEER_NAME:$address" \
        -v "$ROOT:/src" -v "$TLS_VOLUME:/peer-tls:ro" -w /src "$@" "$image" sh -euc "$(proxied_for "$address")
$command"
}

# The Go step's command. Before it runs the peer tests it checks the test files: a
# *_peer_test.go file the in-process build includes, one the peernet build leaves
# out (a misspelt or missing tag), or one that declares a test whose name does not
# start with TestPeer fails the step, and so does a test file of another name that
# only the peernet build includes or that imports the peer harness. Each would leave
# a peer test out of the peer run, which runs the packages of the *_peer_test.go
# files, or put it in the in-process run, without a failure.
# -count=1: every input of a peer test (the TLS volume, the hosts entry, the
# network) is outside the module, so a cached result would stand for a run that
# never happened. -p 1: Go reads the proxy variables once per process, so each
# package's harness binds the one proxy port for its whole run, and two packages
# must not run at once. The modules are downloaded before the proxy variables are
# set. go list runs with -buildvcs=false: the checkout is mounted from the host, so
# the container's user need not own it, git then refuses to read it, and VCS stamping
# would fail every listing. A failed listing stops the step instead of reading as an
# empty list.
GO_PEER_COMMAND='
built() {
    go list -buildvcs=false "$@" -f "{{range .TestGoFiles}}{{\$.Dir}}/{{.}} {{end}}{{range .XTestGoFiles}}{{\$.Dir}}/{{.}} {{end}}" \
        ./sdk/go/... > /tmp/listed || { echo "peer-suites: go list $* failed" >&2; exit 1; }
    tr " " "\n" < /tmp/listed | grep . | sort
}
all="$(find "$PWD/sdk/go" -name "*_peer_test.go" | sort)"
[ -n "$all" ] || { echo "peer-suites: no *_peer_test.go file under sdk/go" >&2; exit 1; }
built > /tmp/inprocess
inprocess="$(printf "%s\n" "$all" | grep -xFf /tmp/inprocess || true)"
[ -z "$inprocess" ] || { echo "peer-suites: built without the peernet tag: $inprocess" >&2; exit 1; }
tagged="$(built -tags peernet)"
for f in $all; do
    printf "%s\n" "$tagged" | grep -qxF "$f" || { echo "peer-suites: the peernet build leaves out $f" >&2; exit 1; }
done
printf "%s\n" "$all" > /tmp/peer
stray="$({ printf "%s\n" "$tagged" | grep -vxFf /tmp/inprocess || true
    grep -rlF --include="*_test.go" "\"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet\"" "$PWD/sdk/go" || true
} | sort -u | grep -vxFf /tmp/peer || true)"
[ -z "$stray" ] || {
    echo "peer-suites: only the peernet build includes these, or they import the peer harness," >&2
    echo "so they hold peer tests, but they are not named *_peer_test.go: $stray" >&2
    exit 1
}
if grep -n "^func Test" $all | grep -v ":func TestPeer" >&2; then
    echo "peer-suites: the tests above, in peer test files, are not named TestPeer..." >&2
    exit 1
fi
go mod download
proxied go test -p 1 -count=1 -tags peernet -run "^TestPeer" $(for f in $all; do dirname "$f"; done | sort -u)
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
                proxied env PYTHONPATH=gen/python:sdk/python /venv/bin/python -m pytest sdk/python/tests \
                    -m peer -q -p no:cacheprovider
            ' -e UV_PROJECT_ENVIRONMENT=/venv -v "$CACHE-uv:/root/.cache/uv" \
                || failed+=(python)
            ;;
        ts)
            # The container's own node_modules, so the checkout's (another platform's
            # binaries) is never read or overwritten.
            run_suite ts "$NODE_IMAGE" '
                npm ci --prefix sdk/ts --no-audit --no-fund --loglevel=error
                cd sdk/ts && proxied env NODE_USE_ENV_PROXY=1 npx vitest run --mode peer
            ' -v "$CACHE-ts-modules:/src/sdk/ts/node_modules" -v "$CACHE-npm:/root/.npm" \
                || failed+=(ts)
            ;;
    esac
done

if [ "${#failed[@]}" -gt 0 ]; then
    die "failed: ${failed[*]}"
fi
echo "==> peer suites passed: ${suites[*]}"
