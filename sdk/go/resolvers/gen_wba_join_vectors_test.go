package resolvers

// Golden-vector emitter for the cross-language fetcher-level HOST+PORT JOIN parity
// corpus. sdk/python `_join_host_port` and sdk/ts `joinDirectoryHost` REPLAY this
// corpus and MUST reproduce the sdk/go `joinDirectoryHost` oracle's answer for
// EVERY vector.
//
// This is the seam wba-url-vectors.json deliberately does not cover. That corpus
// pins the PURE builder, which takes an ALREADY-JOINED host; the join that produces
// that host lives in each language's directory fetcher and was hand-written three
// times, with the three copies disagreeing on a bracketed IPv6 host. Go is the
// oracle here as everywhere else, so this corpus is what holds the other two to it.
//
// COVERAGE (the seam the three languages must agree on): (a) empty-port — the
// domain passes through untouched so the scheme default applies; (b) default-port —
// "443", https's default, is not joined either; (c) domain-with-port-default-port —
// so a domain that carries its own port keeps it; (d) plain-domain — an ordinary
// domain with another port; (e) bare-ipv6 — an unbracketed IPv6 literal gains
// brackets before the port; (f) bracketed-ipv6 — an ALREADY-bracketed literal is
// bracketed AGAIN, because that is what net.JoinHostPort does; (g) domain-with-port
// — a domain that already carries a port is treated as a colon-bearing host and
// bracketed; (h) empty-port-bare-ipv6 — an empty port wins over the colon rule, so
// the literal is left unbracketed.
//
// Each row records its outcome the way NewWBADirectoryFetcher decides it. The port
// argument is deprecated and accepts only https's default, so (d) to (g) are
// refused:port_refused before anything is joined or dialed; their expected_host is
// the join the oracle would build, kept so the three joins stay one. (h) joins to an
// authority that does not form a URL, so it is refused:malformed_url. The rest are
// accepted, and the fetch dials the expected_host. The replays compare this column
// and restate no rule of their own.
//
// DETERMINISM: the inputs are fixed literals, so re-running reproduces
// byte-identical output. Default `go test` asserts the committed file matches a
// fresh emit; FORA_UPDATE_VECTORS=1 rewrites it (same drift-gate shape as
// gen_wba_url_vectors_test.go).

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// wbaJoinVector is one join input pair, the oracle's joined authority, and the
// fetcher's outcome for it.
type wbaJoinVector struct {
	Label        string `json:"label"`
	Domain       string `json:"domain"`
	Port         string `json:"port"`
	ExpectedHost string `json:"expected_host"` // emitted by the Go joinDirectoryHost
	// Outcome is the fetcher's decision, in the one corpus format: "accepted" (the
	// fetch dials https://expected_host), or "refused:<token>" with the token from
	// sdk/parity/reasons.json, and then nothing is dialed.
	Outcome string `json:"outcome"`
}

type wbaJoinCorpus struct {
	Note    string          `json:"note"`
	Vectors []wbaJoinVector `json:"vectors"`
}

// wbaJoinOutcome decides a row the way NewWBADirectoryFetcher does: its deprecated
// port argument is refused first, then the URL it builds must form a request
// (http.NewRequestWithContext, which the fetch uses; never sent here).
func wbaJoinOutcome(port, host string) string {
	if refuseDirectoryOptions("", port) != nil {
		return "refused:port_refused"
	}
	if _, err := http.NewRequestWithContext(
		context.Background(), http.MethodGet, WBADirectoryURL("https", host), nil,
	); err != nil {
		return "refused:malformed_url"
	}
	return "accepted"
}

func buildWBAJoinCorpus() wbaJoinCorpus {
	build := func(label, domain, port string) wbaJoinVector {
		host := joinDirectoryHost(domain, port)
		return wbaJoinVector{
			Label:        label,
			Domain:       domain,
			Port:         port,
			ExpectedHost: host,
			Outcome:      wbaJoinOutcome(port, host),
		}
	}
	return wbaJoinCorpus{
		Note: "fetcher-level host+port join, produced by the sdk/go joinDirectoryHost oracle " +
			"(an empty port and 443 pass the domain through, any other port is joined by " +
			"net.JoinHostPort); go/py/ts all replay it and must match every row. outcome is the " +
			"fetcher's decision: accepted rows dial https://expected_host; the port argument is " +
			"deprecated and accepts only https's default, so a row naming another port is " +
			"refused:port_refused before anything is dialled",
		Vectors: []wbaJoinVector{
			build("empty-port", "exchange.example", ""),
			build("default-port", "exchange.example", "443"),
			build("domain-with-port-default-port", "exchange.example:8443", "443"),
			build("plain-domain", "exchange.example", "8443"),
			build("bare-ipv6", "::1", "8443"),
			build("bracketed-ipv6", "[::1]", "8443"),
			build("domain-with-port", "exchange.example:8443", "9000"),
			build("empty-port-bare-ipv6", "::1", ""),
		},
	}
}

// TestGenerateWBAJoinVector emits the host+port join golden vector. Default run
// asserts the committed file is byte-identical to a fresh emit;
// FORA_UPDATE_VECTORS=1 rewrites it.
func TestGenerateWBAJoinVector(t *testing.T) {
	t.Parallel()
	corpus := buildWBAJoinCorpus()
	path := filepath.Join("testdata", "wba-join-vectors.json")

	if os.Getenv("FORA_UPDATE_VECTORS") == "1" {
		writeWBAJoinVector(t, path, corpus)
		return
	}
	want, err := json.MarshalIndent(corpus, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want = append(want, '\n')
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(got) != string(want) {
		t.Fatalf("%s is stale; re-run with FORA_UPDATE_VECTORS=1 to regenerate", path)
	}
}

func writeWBAJoinVector(t *testing.T, path string, corpus wbaJoinCorpus) {
	t.Helper()
	b, err := json.MarshalIndent(corpus, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	b = append(b, '\n')
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
