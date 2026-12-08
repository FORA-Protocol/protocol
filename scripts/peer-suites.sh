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
# peer and the SDK under test run in that one container: each peer listens on the
# container's own address, under one name of the cast, and a hosts entry maps every
# name of the cast to that address.
#
# The cast and the reserved names are written once, in sdk/parity/peer-network.json
# (read here with python3): the leaf certificate names every host of the cast as a DNS
# name under the file's domain, and the container's hosts file also maps each reserved
# name to its reserved address (10.0.0.5, fd00::1 and the like), so the guard's
# name-based refusals have a name that resolves to a refused address and no peer there.
#
# The Python and TypeScript suites also get a DNS server, scripts/peer-dns.py in a container
# of its own, for the answers a hosts file cannot give: each name of the file's dns_zone
# spells the answer the server gives for it (an address, no address, or no such name). The
# suite's container takes it as its nameserver once its packages are installed, so the SDK
# resolves such a name through the platform's resolver.
#
# Each run mints a test CA and one leaf, in a volume mounted read-only at
# /peer-tls (ca.pem, leaf.pem, leaf.key), and puts the CA in capath/ under the
# name OpenSSL looks a root up by (openssl rehash), for a trust parameter whose
# roots are a directory. The leaf names the cast as its DNS names and no IP address,
# so a leg that checked the certificate against the address it dialled instead of the
# name it was given fails; each harness reads the names from the leaf. A suite trusts that CA only through its SDK's explicit
# trust parameter; no environment variable makes it trusted. The Python suite sets
# SSL_CERT_FILE to the CA in its refusal case, to show that the SDK ignores it.
#
# No transport an SDK builds takes a proxy from the environment. Each suite's test
# process runs under `proxied`: every variable of PROXY_VARIABLES names port
# PROXY_PORT of the container's own address, where the suite's harness listens and
# requires that no connection arrives from a leg (and NODE_USE_ENV_PROXY=1 makes Node
# honour them, so a leg that fell back to the global fetch would be proxied). Before
# the first leg, each harness sends one request through its runtime's own
# proxy-aware client, and fails unless the listener counts it: a test process run
# without `proxied`, or without NODE_USE_ENV_PROXY=1, fails there. The mint step
# writes PROXY_PORT and the variables' names into /peer-tls/proxy.json, the channel
# the leaf and the test CA come through: each harness reads the port and the names
# from it, listens on its own address at that port, and reads no environment, so the
# list is written here alone. The install steps run without the variables, so a
# package manager is never pointed at that listener.
#
# What each suite runs, and what the host never runs: a test that sends a request runs
# only here, so no run outside the container sends one and none is skipped.
#   go      the whole of ./sdk/go/..., one package at a time (-p 1), because Go reads the
#           proxy variables once per process. A test that sends a request fails outside
#           the container, so `make proto` runs the other packages of the module on the host.
#   python  the whole of sdk/python/tests. Some of its tests need the repository's own tools
#           (git for the scope reader, go for the API-surface oracle), so the run gives the
#           container git (apt) and the pinned Go toolchain (copied from GO_IMAGE into a
#           cached volume); a test whose tool is missing fails, and none skips.
#   ts      the whole of sdk/ts (vitest's global setup, sdk/ts/vitest.config.ts, starts the
#           proxy listener in every run). A test that asks for a peer fails outside it.
#           PEER_TS_ZOD=4 installs Zod 4 first, for the second major the package supports.
# No language's suite is split into peer and other tests by a marker or a mode, so the host
# runs none of them.
# Docker is required; without it this script fails.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PEER_NET="$ROOT/scripts/peer-net.sh"

# The pinned runner images, each a multi-architecture index digest.
GO_IMAGE="golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52"
# The uv image's tag names the uv .github/actions/setup-uv pins;
# sdk/python/tests/test_peer_network_addresses.py checks that the two agree.
PYTHON_IMAGE="ghcr.io/astral-sh/uv:0.12.11-python3.12-trixie-slim@sha256:5c3dfb9213dc91565ee6a14ad42ebaf2821d25f1d18ebcbaf70c65a2dbc4a8c7"
# Node honours NODE_USE_ENV_PROXY from 22.21 on; an older Node ignores it, so its
# global fetch never reaches the proxy listener and the TypeScript harness's canary
# fails.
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
# every variable of PROXY_VARIABLES set to http://ADDRESS:PROXY_PORT. The subshell keeps
# them off the commands that follow.
proxied_for() {
    local variable exports=""
    for variable in $PROXY_VARIABLES; do
        exports="$exports export $variable=http://$1:$PROXY_PORT;"
    done
    printf 'proxied() ( %s exec "$@" )\n' "$exports"
}

# The static host number of the DNS server, in the upper half of the /24 like the suites'.
DNS_HOST=203

die() {
    echo "peer-suites: $*" >&2
    exit 1
}

# The names of the peer network, from sdk/parity/peer-network.json: DOMAIN, DNS_ZONE, CAST (the short
# names, space separated) and RESERVED (one "name address" pair per line).
command -v python3 >/dev/null 2>&1 || die "python3 is not installed; it reads sdk/parity/peer-network.json"
NETWORK_ENV="$(python3 -I - "$ROOT/sdk/parity/peer-network.json" <<'PY'
import json, shlex, sys

network = json.load(open(sys.argv[1]))
print("DOMAIN=" + shlex.quote(network["domain"]))
print("DNS_ZONE=" + shlex.quote(network["dns_zone"]))
print("CAST=" + shlex.quote(" ".join(network["cast"])))
print("RESERVED=" + shlex.quote("\n".join(f'{r["name"]} {r["address"]}' for r in network["reserved"])))
PY
)"
eval "$NETWORK_ENV"

# The caches every run of this checkout reuses, one set per checkout.
CACHE="fora-peer-$(printf '%s' "$ROOT" | cksum | cut -d' ' -f1)"

command -v docker >/dev/null 2>&1 || die "docker is not installed; the peer suites need it (https://docs.docker.com/get-docker/)"
docker info >/dev/null 2>&1 || die "the Docker daemon is not reachable; start it and run again"

suites=("$@")
[ "${#suites[@]}" -gt 0 ] || suites=(go python ts)
for suite in "${suites[@]}"; do
    host_of "$suite" >/dev/null || die "unknown suite '$suite' (go, python or ts)"
done

NAME="fora-peer-$$-$RANDOM"
TLS_VOLUME="$NAME-tls"
DNS_NAME="$NAME-dns"
cleanup() {
    docker rm -f "$DNS_NAME" >/dev/null 2>&1 || true
    "$PEER_NET" network-down "$NAME" || true
    docker volume rm "$TLS_VOLUME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

"$PEER_NET" prune "$ROOT"
PREFIX="$("$PEER_NET" network-up "$NAME")"

# The test CA and the leaf of the cast, minted per run; neither outlives it.
CAST_NAMES=""
for name in $CAST; do
    CAST_NAMES="$CAST_NAMES${CAST_NAMES:+,}DNS:$name.$DOMAIN"
done
docker volume create "$TLS_VOLUME" >/dev/null
docker run --rm -v "$TLS_VOLUME:/peer-tls" -w /peer-tls "$GO_IMAGE" sh -euc '
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
        -keyout ca.key -out ca.pem -subj "/CN=FORA peer suites test CA" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout leaf.key -out leaf.csr -subj "/CN=$2" 2>/dev/null
    printf "subjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" \
        "$1" > leaf.ext
    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 \
        -extfile leaf.ext -out leaf.pem 2>/dev/null
    rm ca.key ca.srl leaf.csr leaf.ext
    mkdir capath
    cp ca.pem capath/ca.pem
    openssl rehash capath
    chmod 0644 ca.pem leaf.pem leaf.key capath/ca.pem
    chmod 0755 capath
    shift 2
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
' mint "$CAST_NAMES" "peer.$DOMAIN" "$PROXY_PORT" $PROXY_VARIABLES

# hosts_of ADDRESS prints the --add-host arguments of the container, one per line: every
# name of the cast maps to ADDRESS, every reserved name to its reserved address.
hosts_of() {
    local name reserved
    for name in $CAST; do
        printf '%s\n' --add-host "$name.$DOMAIN:$1"
    done
    while read -r name reserved; do
        printf '%s\n' --add-host "$name.$DOMAIN:$reserved"
    done <<HOSTS
$RESERVED
HOSTS
}

# The DNS server of the run (see the header). It stops by itself after two hours, so a run
# that was killed leaves no container holding the network.
docker run -d --rm --name "$DNS_NAME" --network "$NAME" --ip "$PREFIX.$DNS_HOST" \
    -v "$ROOT/scripts/peer-dns.py:/peer-dns.py:ro" --entrypoint timeout "$PYTHON_IMAGE" \
    7200 python3 -I /peer-dns.py "$DNS_ZONE" "$PREFIX.$DNS_HOST" >/dev/null
for attempt in $(seq 1 100); do
    docker logs "$DNS_NAME" 2>/dev/null | grep -qx ready && break
    [ "$attempt" -lt 100 ] || die "the DNS server did not start: $(docker logs "$DNS_NAME" 2>&1)"
    sleep 0.1
done
# What a suite's command runs to take that server as its nameserver. The hosts file still
# answers the cast and the reserved names first.
USE_PEER_DNS="printf 'nameserver $PREFIX.$DNS_HOST\noptions timeout:5 attempts:1\n' > /etc/resolv.conf"

# run_suite SUITE IMAGE COMMAND [docker-run-args...]
run_suite() {
    local suite="$1" image="$2" command="$3" address hosts=() host
    shift 3
    address="$PREFIX.$(host_of "$suite")"
    while IFS= read -r host; do hosts+=("$host"); done < <(hosts_of "$address")
    echo "==> peer suite: $suite at $address"
    docker run --rm --network "$NAME" --ip "$address" "${hosts[@]}" \
        -v "$ROOT:/src" -v "$TLS_VOLUME:/peer-tls:ro" -w /src "$@" "$image" sh -euc "$(proxied_for "$address")
$command"
}

# The whole Go suite. GOFLAGS=-buildvcs=false: the checkout is mounted from the host, so the
# container's user need not own it; git then refuses to read it, and Go's VCS stamping would
# fail every build. -count=1: every input of a peer test (the TLS volume, the hosts file, the
# network) is outside the module, so a cached result would stand for a run that never
# happened. -p 1: see the header. The modules are downloaded before the proxy variables are set.
GO_PEER_COMMAND='export GOFLAGS=-buildvcs=false
    go mod download
    proxied go test -count=1 -p 1 ./sdk/go/...'

failed=()
for suite in "${suites[@]}"; do
    case "$suite" in
        go)
            run_suite go "$GO_IMAGE" "$GO_PEER_COMMAND" \
                -e GOCACHE=/go-build -v "$CACHE-go-mod:/go/pkg/mod" -v "$CACHE-go-build:/go-build" \
                || failed+=(go)
            ;;
        python)
            # --no-install-project, --no-install-package: the SDK and the generated package are
            # read from the tree through PYTHONPATH, so nothing is built into the mounted
            # checkout. A build there leaves files the container's root owns, which a later
            # build on the host cannot update.
            go_root="$CACHE-go-root-$(printf '%s' "$GO_IMAGE" | cksum | cut -d' ' -f1)"
            docker run --rm -v "$go_root:/dst" "$GO_IMAGE" sh -euc \
                'test -x /dst/bin/go || cp -a /usr/local/go/. /dst/' || { failed+=(python); continue; }
            # A linked worktree's .git file names a directory of the host: mount the
            # repository's own git directory, read-only, at that same path.
            git_common="$(cd "$ROOT" && git rev-parse --path-format=absolute --git-common-dir)"
            run_suite python "$PYTHON_IMAGE" '
                apt-get update -qq >/dev/null
                DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends git ca-certificates >/dev/null 2>&1
                git config --global --add safe.directory /src
                uv sync --project sdk/python --locked --extra test --no-install-project --no-install-package fora-protocol --quiet
                export PATH="$PATH:/goroot/bin" GOFLAGS=-buildvcs=false GOMODCACHE=/go/pkg/mod GOCACHE=/go-build
                go mod download
                '"$USE_PEER_DNS"'
                proxied env PYTHONPATH=gen/python:sdk/python /venv/bin/python -m pytest sdk/python/tests \
                    -q -p no:cacheprovider
            ' -e UV_PROJECT_ENVIRONMENT=/venv -e UV_CACHE_DIR=/uv-cache -v "$CACHE-uv:/uv-cache" \
                -v "$git_common:$git_common:ro" -v "$go_root:/goroot:ro" -v "$CACHE-go-mod:/go/pkg/mod" -v "$CACHE-go-build:/go-build" \
                || failed+=(python)
            ;;
        ts)
            # The container's own node_modules, so the checkout's (another platform's
            # binaries) is never read or overwritten.
            run_suite ts "$NODE_IMAGE" '
                npm ci --prefix sdk/ts --no-audit --no-fund --loglevel=error
                if [ "$ZOD" = 4 ]; then
                    npm install --prefix sdk/ts --no-save --no-audit --no-fund --loglevel=error zod@4
                    version="$(node -p "require(\"/src/sdk/ts/node_modules/zod/package.json\").version")"
                    case "$version" in 4.*) echo "zod $version" ;; *) echo "zod@4 requested, installed $version" >&2; exit 1 ;; esac
                fi
                '"$USE_PEER_DNS"'
                cd sdk/ts && proxied env NODE_USE_ENV_PROXY=1 npx vitest run
            ' -e ZOD="${PEER_TS_ZOD:-3}" -v "$CACHE-ts-modules:/src/sdk/ts/node_modules" -e npm_config_cache=/npm-cache -v "$CACHE-npm:/npm-cache" \
                || failed+=(ts)
            ;;
    esac
done

if [ "${#failed[@]}" -gt 0 ]; then
    die "failed: ${failed[*]}"
fi
echo "==> peer suites passed: ${suites[*]}"
