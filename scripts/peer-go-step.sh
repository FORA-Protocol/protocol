# The Go peer suite's step, sourced by scripts/peer-suites.sh inside the Go container
# from the checkout's root, after the runner defines `proxied`. POSIX sh, run with -eu.
#
# Before it runs the peer tests it checks the test files: a *_peer_test.go file the
# in-process build includes, one the peernet build leaves out (a misspelt or missing
# tag), or one that declares a test whose name does not start with TestPeer fails the
# step, and so does a test file of another name that only the peernet build includes or
# that imports the peer harness. Each would leave a peer test out of the peer run,
# which runs the packages of the *_peer_test.go files, or put it in the in-process run,
# without a failure. A `go list` that fails stops the step with go's own error, so the
# checks never read a failed listing as an empty one.
#
# GOFLAGS=-buildvcs=false: the checkout is mounted from the host, so the container's
# user need not own it; git then refuses to read it, and Go's VCS stamping would fail
# every listing and build. Nothing here needs VCS information.
# -count=1: every input of a peer test (the TLS volume, the hosts entry, the network)
# is outside the module, so a cached result would stand for a run that never happened.
# -p 1: Go reads the proxy variables once per process, so each package's harness binds
# the one proxy port for its whole run, and two packages must not run at once. The
# modules are downloaded before the proxy variables are set.

GOFLAGS="${GOFLAGS:+$GOFLAGS }-buildvcs=false"
export GOFLAGS
work="$(mktemp -d)"

# built [go list flags...]: every test file the build includes, one absolute path per
# line, sorted.
built() {
    if ! go list "$@" -f "{{range .TestGoFiles}}{{\$.Dir}}/{{.}} {{end}}{{range .XTestGoFiles}}{{\$.Dir}}/{{.}} {{end}}" \
        ./sdk/go/... > "$work/listed"; then
        echo "peer-suites: go list${*:+ $*} failed; go's error is above" >&2
        exit 1
    fi
    tr " " "\n" < "$work/listed" | grep . | sort || true
}

all="$(find "$PWD/sdk/go" -name "*_peer_test.go" | sort)"
[ -n "$all" ] || { echo "peer-suites: no *_peer_test.go file under sdk/go" >&2; exit 1; }
built > "$work/inprocess"
inprocess="$(printf "%s\n" "$all" | grep -xFf "$work/inprocess" || true)"
[ -z "$inprocess" ] || { echo "peer-suites: built without the peernet tag: $inprocess" >&2; exit 1; }
built -tags peernet > "$work/tagged"
for f in $all; do
    grep -qxF "$f" "$work/tagged" || { echo "peer-suites: the peernet build leaves out $f" >&2; exit 1; }
done
printf "%s\n" "$all" > "$work/peer"
stray="$({ grep -vxFf "$work/inprocess" "$work/tagged" || true
    grep -rlF --include="*_test.go" "\"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet\"" "$PWD/sdk/go" || true
} | sort -u | grep -vxFf "$work/peer" || true)"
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
