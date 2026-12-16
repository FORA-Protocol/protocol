package resolvers

// SSRF-face golden-vector emitter. The shared adversarial address + scheme
// corpora ARE the security policy: the Go classifier (ssrfBlocked / allowedScheme)
// self-checks against the intended verdicts here at generation, and the TS/Python
// transports consume the exact same JSON — so a per-language gap (a missed prefix, an
// unstripped IPv6 zone, a permitted bad scheme) fails the parity suite instead of
// shipping as a single-language bypass.
//
// An address row's outcome is the guarded client's own: a row the classifier refuses
// is sent through NewGuardedClient, which refuses a literal address before any dial,
// and the row records the token its error carries. Each SDK replays those rows through
// its guarded client and compares that token. A row the classifier accepts is a public
// address, which a guarded client would dial, so it is recorded and replayed at the
// classifier.
//
// It only compares (it asserts the committed files match a fresh emit); a mismatch leaves a
// .got file beside the corpus (vectorio.Check). This is TEST INFRASTRUCTURE. It lives in
// the resolvers (L2) package because the SSRF guard it self-checks lives here, alongside
// the transport that applies it.

import (
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peerleg"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// ssrfAddressVector is one adversarial address-classification case: the input
// address (as it might arrive resolved) and what the SSRF guard does with it, in the
// one corpus format: "accepted", or "refused:<token>" with the guarded client's token.
type ssrfAddressVector struct {
	Name    string `json:"name"`
	Addr    string `json:"addr"`
	Outcome string `json:"outcome"`
}

// buildSSRFAddressVectors is the shared hostile/benign address corpus. Every
// evasion class the three transports must agree on lives here in one place;
// adding a case forces all three SDKs to handle it. The emitter self-checks that
// the Go classifier (ssrfBlocked) matches the intended verdict, so a Go bug —
// e.g. a zoned-address bypass — fails HERE, at generation.
func buildSSRFAddressVectors(t *testing.T) []ssrfAddressVector {
	cases := []struct {
		name, addr string
		blocked    bool
	}{
		// Benign public — MUST be allowed.
		{"public_v4_dns", "8.8.8.8", false},
		{"public_v4_example", "93.184.216.34", false},
		{"public_v6_cloudflare", "2606:4700:4700::1111", false},
		{"v4mapped_public", "::ffff:8.8.8.8", false}, // unwraps to a public v4
		// RFC 1918 / CGNAT / 0-net / loopback / link-local (v4).
		{"rfc1918_10", "10.0.0.1", true},
		{"rfc1918_172", "172.16.5.5", true},
		{"rfc1918_192", "192.168.1.1", true},
		{"cgnat", "100.64.0.1", true},
		{"zero_net", "0.1.2.3", true},
		{"loopback_v4", "127.0.0.1", true},
		{"link_local_v4_imds", "169.254.169.254", true},
		{"test_net_1", "192.0.2.7", true},
		{"benchmarking", "198.18.0.1", true},
		{"multicast_v4", "224.0.0.1", true},
		{"reserved_240", "240.0.0.1", true},
		{"broadcast", "255.255.255.255", true},
		// IPv6 loopback / ULA / link-local, incl. ZONED forms.
		{"loopback_v6", "::1", true},
		{"ula", "fc00::1", true},
		{"link_local_v6", "fe80::1", true},
		{"link_local_v6_zoned", "fe80::1%eth0", true},
		{"ula_imds_zoned", "fd00:ec2::254%1", true},
		{"documentation_v6", "2001:db8::1", true},
		// v6 literals embedding a private v4 — must unwrap and re-check.
		{"v4mapped_private", "::ffff:10.0.0.1", true},
		{"nat64_imds", "64:ff9b::a9fe:a9fe", true}, // 169.254.169.254
		// 6to4 (2002::/16) and IPv4-compatible (::a.b.c.d), which embed an IPv4 address.
		{"sixtofour_private", "2002:0a00:0001::1", true},
		{"v4compat_private", "::a00:1", true}, // ::10.0.0.1
	}
	out := make([]ssrfAddressVector, 0, len(cases))
	for _, c := range cases {
		a, err := netip.ParseAddr(c.addr)
		if err != nil {
			t.Fatalf("ssrf vector %s: parse %q: %v", c.name, c.addr, err)
		}
		if got := ssrfBlocked(a); got != c.blocked {
			t.Fatalf("ssrf policy drift: %s (%s) ssrfBlocked=%v want %v", c.name, c.addr, got, c.blocked)
		}
		// The guarded client refuses a literal address before any dial.
		outcome := vectorio.Accepted
		if c.blocked {
			err := guardedGet(t, NewGuardedClient(), reservedURL(c.addr, "443"))
			outcome = vectorio.OutcomeOf(t, c.name, err, helpers.RefusalReason)
		}
		if want := refusedUnless(!c.blocked, reasonAddressRefused); outcome != want {
			t.Fatalf("ssrf guard drift: %s (%s) the guarded client answers %s, want %s", c.name, c.addr, outcome, want)
		}
		out = append(out, ssrfAddressVector{Name: c.name, Addr: c.addr, Outcome: outcome})
	}
	return out
}

// ssrfSchemeVector is one case of the https-only scheme allowlist (peerleg.Allows), in
// the one corpus format: "accepted", or "refused:scheme_refused". The allowlist decides
// which redirect targets SSRFCheckRedirect follows and which directory references and
// document URLs are fetchable at all; every client the SDK builds, and every document
// read through a client the caller supplies, applies it.
type ssrfSchemeVector struct {
	Name   string `json:"name"`
	Scheme string `json:"scheme"`
	// Port says whether a replay's URL of this scheme names a port. A file URL has no port
	// (RFC 8089, and the WHATWG URL parser refuses one), so its row's URL names the host
	// alone; every other row's URL names the host and port of the peer it reads.
	Port    bool   `json:"port"`
	Outcome string `json:"outcome"`
}

// buildSSRFSchemeVectors is the shared scheme-allowlist corpus. A denylist is
// unwinnable (http/ftp/ftps/telnet/gopher/file/data/dict/ldap/…), so the policy is an
// allowlist of https alone. Each row's outcome is the allowlist's verdict on that scheme
// alone, which a request URL meets. The emitter reads it from the public SSRFCheckRedirect
// with no earlier hop (the redirect-scheme corpus records the hops), and self-checks it
// against peerleg.Allows.
func buildSSRFSchemeVectors(t *testing.T) []ssrfSchemeVector {
	cases := []struct {
		name, scheme string
		allowed      bool
	}{
		{"http", "http", false},
		{"https", "https", true},
		{"https_upper", "HTTPS", true}, // case-insensitive (RFC 3986)
		{"ftp", "ftp", false},
		{"ftps", "ftps", false},
		{"telnet", "telnet", false},
		{"gopher", "gopher", false},
		{"file", "file", false},
		{"data", "data", false},
		{"dict", "dict", false},
		{"ldap", "ldap", false},
		{"ws", "ws", false},
		{"wss", "wss", false},
	}
	out := make([]ssrfSchemeVector, 0, len(cases))
	for _, c := range cases {
		if got := peerleg.Allows(c.scheme); got != c.allowed {
			t.Fatalf("ssrf scheme drift: %s (%s) Allows=%v want %v", c.name, c.scheme, got, c.allowed)
		}
		port := c.scheme != "file"
		authority := "peer.example"
		if port {
			authority += ":4433"
		}
		target, err := url.Parse(c.scheme + "://" + authority + "/")
		if err != nil {
			t.Fatalf("ssrf scheme: %s: the row's URL does not parse: %v", c.name, err)
		}
		outcome := vectorio.OutcomeOf(t, c.name, SSRFCheckRedirect(&http.Request{URL: target}, nil), helpers.RefusalReason)
		if want := refusedUnless(c.allowed, peerleg.ReasonSchemeRefused); outcome != want {
			t.Fatalf("ssrf scheme drift: %s (%s) SSRFCheckRedirect answers %s, want %s", c.name, c.scheme, outcome, want)
		}
		out = append(out, ssrfSchemeVector{Name: c.name, Scheme: c.scheme, Port: port, Outcome: outcome})
	}
	return out
}

// refusedUnless is the outcome a row is meant to have: accepted, or refused with token.
func refusedUnless(accepted bool, token string) string {
	if accepted {
		return vectorio.Accepted
	}
	return vectorio.Outcome(token)
}

// ssrfRedirectVector is one redirect-depth case: a chain of `hops` redirects and what
// the guarded client does with its last hop, in the one corpus format: "accepted", or
// "refused:redirect_refused". The cap is deny-by-default and SHARED: no SDK may inherit
// its HTTP library's looser default (~20 hops). Each SDK replays the rows through its
// guarded client against a live chain of redirects (the peer suites).
type ssrfRedirectVector struct {
	Name    string `json:"name"`
	Hops    int    `json:"hops"`
	Outcome string `json:"outcome"`
}

// buildSSRFRedirectVectors is the shared redirect-depth corpus. A chain is followed up
// to maxWBARedirects hops and refused beyond it; the boundary cases (exactly at, one
// over) are the ones a per-language default would silently get wrong. Each row's outcome
// is what the guarded client's own CheckRedirect answers for the chain's last hop, with
// the hops before it as via, and the emitter self-checks it against redirectChainRefused.
func buildSSRFRedirectVectors(t *testing.T) []ssrfRedirectVector {
	cases := []struct {
		name    string
		hops    int
		refused bool
	}{
		{"no_redirect", 0, false},
		{"one_hop", 1, false},
		{"under_cap", 4, false},
		{"at_cap", maxWBARedirects, false},          // exactly the cap: followed
		{"one_over_cap", maxWBARedirects + 1, true}, // the next hop: refused
		{"library_default_20", 20, true},            // the loose library default must be refused
	}
	checkRedirect := NewGuardedClient().CheckRedirect
	out := make([]ssrfRedirectVector, 0, len(cases))
	for _, c := range cases {
		if got := redirectChainRefused(c.hops); got != c.refused {
			t.Fatalf("ssrf redirect drift: %s (hops=%d) redirectChainRefused=%v want %v", c.name, c.hops, got, c.refused)
		}
		req := &http.Request{URL: &url.URL{Scheme: "https", Host: "peer.example", Path: "/"}}
		via := make([]*http.Request, c.hops)
		for i := range via {
			via[i] = req
		}
		outcome := vectorio.OutcomeOf(t, c.name, checkRedirect(req, via), helpers.RefusalReason)
		if want := refusedUnless(!c.refused, reasonRedirectRefused); outcome != want {
			t.Fatalf("ssrf redirect drift: %s (hops=%d) the guarded client answers %s, want %s",
				c.name, c.hops, outcome, want)
		}
		out = append(out, ssrfRedirectVector{Name: c.name, Hops: c.hops, Outcome: outcome})
	}
	return out
}

// ssrfRedirectSchemeVector is one redirect hop, from a URL of scheme from to a target of
// scheme to, and the outcome of following it: the https-only allowlist applies to the
// target and to the request the hop leaves, so a hop from plaintext is refused too.
type ssrfRedirectSchemeVector struct {
	Name    string `json:"name"`
	From    string `json:"from"`
	To      string `json:"to"`
	Outcome string `json:"outcome"`
}

// buildSSRFRedirectSchemeVectors is the shared redirect-step corpus. Each row's outcome is
// what the public SSRFCheckRedirect answers for the hop, with the request it leaves as via.
func buildSSRFRedirectSchemeVectors(t *testing.T) []ssrfRedirectSchemeVector {
	cases := []struct {
		name, from, to string
		refused        bool
	}{
		{"https_to_https", "https", "https", false},
		{"http_to_http", "http", "http", true},   // plaintext on both ends
		{"http_to_https", "http", "https", true}, // a hop that leaves plaintext
		{"https_to_http", "https", "http", true}, // the step down
		{"https_to_ws", "https", "ws", true},
		{"http_to_ftp", "http", "ftp", true},
	}
	out := make([]ssrfRedirectSchemeVector, 0, len(cases))
	for _, c := range cases {
		from := &http.Request{URL: &url.URL{Scheme: c.from, Host: "origin.example", Path: "/"}}
		to := &http.Request{URL: &url.URL{Scheme: c.to, Host: "target.example", Path: "/"}}
		outcome := vectorio.OutcomeOf(t, c.name, SSRFCheckRedirect(to, []*http.Request{from}), helpers.RefusalReason)
		if want := refusedUnless(!c.refused, peerleg.ReasonSchemeRefused); outcome != want {
			t.Fatalf("ssrf redirect-scheme drift: %s SSRFCheckRedirect answers %s, want %s", c.name, outcome, want)
		}
		out = append(out, ssrfRedirectSchemeVector{Name: c.name, From: c.from, To: c.to, Outcome: outcome})
	}
	return out
}

// ssrfHostSetVector is one MULTI-ADDRESS host case: the set of addresses a single
// hostname resolves to and whether the guard MUST refuse the WHOLE host. The
// oracle is conservative and single-rule: fail closed if ANY resolved address is
// reserved (so a rebinding / round-robin DNS answer cannot land a later connect on
// the reserved member). The Go emitter self-checks anyAddrBlocked; TS/Python replay it.
type ssrfHostSetVector struct {
	Name  string   `json:"name"`
	Addrs []string `json:"addrs"`
	// Outcome is "accepted" when every address is public, else "refused:address_refused".
	Outcome string `json:"outcome"`
}

// buildSSRFHostSetVectors is the shared multi-address corpus. The interesting
// cases are the MIXED sets: a hostname that resolves to [public, reserved] must be
// refused outright, matching the conservative single-rule oracle all three SDKs
// converge on. The emitter self-checks anyAddrBlocked against the intended verdict.
func buildSSRFHostSetVectors(t *testing.T) []ssrfHostSetVector {
	cases := []struct {
		name    string
		addrs   []string
		blocked bool
	}{
		{"all_public", []string{"8.8.8.8", "2606:4700:4700::1111"}, false},
		{"single_public", []string{"93.184.216.34"}, false},
		{"single_reserved", []string{"127.0.0.1"}, true},
		{"public_then_loopback", []string{"93.184.216.34", "127.0.0.1"}, true}, // mixed: fail closed
		{"loopback_then_public", []string{"127.0.0.1", "8.8.8.8"}, true},       // order-independent
		{"public_then_imds", []string{"8.8.8.8", "169.254.169.254"}, true},     // rebinding/round-robin evasion
		{"dual_stack_public", []string{"93.184.216.34", "2001:4860:4860::8888"}, false},
		{"public_v6_then_ula", []string{"2606:4700:4700::1111", "fc00::1"}, true},
	}
	out := make([]ssrfHostSetVector, 0, len(cases))
	for _, c := range cases {
		addrs := make([]netip.Addr, 0, len(c.addrs))
		for _, s := range c.addrs {
			a, err := netip.ParseAddr(s)
			if err != nil {
				t.Fatalf("hostset vector %s: parse %q: %v", c.name, s, err)
			}
			addrs = append(addrs, a)
		}
		if got := anyAddrBlocked(addrs); got != c.blocked {
			t.Fatalf("ssrf hostset drift: %s anyAddrBlocked=%v want %v", c.name, got, c.blocked)
		}
		out = append(
			out,
			ssrfHostSetVector{Name: c.name, Addrs: c.addrs, Outcome: refusedUnless(!c.blocked, reasonAddressRefused)},
		)
	}
	return out
}

// TestGenerateSSRFVectors renders the shared SSRF address, scheme, redirect, redirect-scheme
// and host-set corpora and requires each committed file to match (vectorio.Check).
func TestGenerateSSRFVectors(t *testing.T) {
	docs := []struct {
		file string
		doc  any
	}{
		{"ssrf-address-vectors.json", map[string]any{"vectors": buildSSRFAddressVectors(t)}},
		{"ssrf-scheme-vectors.json", map[string]any{"vectors": buildSSRFSchemeVectors(t)}},
		{"ssrf-redirect-vectors.json", map[string]any{"vectors": buildSSRFRedirectVectors(t)}},
		{"ssrf-redirect-scheme-vectors.json", map[string]any{"vectors": buildSSRFRedirectSchemeVectors(t)}},
		{"ssrf-hostset-vectors.json", map[string]any{"vectors": buildSSRFHostSetVectors(t)}},
	}
	for _, d := range docs {
		path := filepath.Join("testdata", d.file)
		vectorio.Require(t, path, d.doc)
	}
}
