package connect_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/recorder"
)

// The transport guarantees the offer-derived leg claims, driven end to end.
//
// The verb tests reach their Exchanges as peers on the peer network, at addresses the
// guard passes. These leave the guard to refuse what it exists to refuse, a loopback
// or private address, and prove it bites.

// fixedEndpoint is an EndpointResolver that answers with one endpoint, so a test
// can drive the dial without standing up a manifest server. It is the seam's
// stated purpose.
type fixedEndpoint struct{ endpoint string }

func (f fixedEndpoint) ResolveEndpoint(_ context.Context, _ string) (string, error) {
	return f.endpoint, nil
}

// A private address is refused at DIAL time even when it passes every routing
// check — the endpoint is anchored to the domain that advertised it, so the
// same-host rule is satisfied and only the address guard stands between a signed
// report and a host inside the caller's own network.
//
// The guard is deliberately NOT disabled here: an option cannot remove it, and
// this test is what proves the leg is guarded at all.
func TestReportUsage_GuardRefusesAPrivateEndpoint(t *testing.T) {
	sig := newSigningFixture(t)
	client := homeClient(sig,
		// Anchored to the domain, so the check passes: localhost:1 advertises
		// localhost:1. The PORT is named on both sides deliberately — anchoring
		// compares it, so an endpoint on a port the exchange value does not carry
		// would be refused by the routing check and this test would prove nothing
		// about the guard. Only the dial-time address guard can refuse this.
		foraconnect.WithEndpointResolver(fixedEndpoint{endpoint: "https://localhost:1"}),
	)

	_, err := client.ReportUsage(context.Background(), &forav1.UsageReport{
		Exchange:      "localhost:1",
		TransactionId: "txn-1",
	})
	if err == nil {
		t.Fatal("a signed report to a private address must be refused")
	}
	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) {
		t.Fatalf("error = %v, want a CallError", err)
	}
	if reason := helpers.RefusalReason(err); reason != "address_refused" {
		t.Errorf("error = %v (%q), want the dial-time address guard's address_refused", err, reason)
	}
}

// A base supplied through WithGuardedBaseTransport goes UNDER the guard. Passing one
// must not reopen the address guard: that is what tells it from WithPeerTransport,
// which supplies a whole round-tripper in place of the guarded one.
//
// The TLS-dialer case is the one that matters: net/http prefers a transport's own
// TLS dialer over DialContext on https, which is every FORA leg, so a base
// carrying one would take the dial past the address pin entirely. An empty base
// cannot express that, which is why it alone proved less than it appeared to.
func TestReportUsage_GuardSurvivesACallerSuppliedTransport(t *testing.T) {
	bases := map[string]*http.Transport{
		"empty": {},
		"custom TLS dialer": {
			DialTLSContext: func(_ context.Context, network, addr string) (net.Conn, error) {
				return tls.Dial(
					network,
					addr,
					&tls.Config{InsecureSkipVerify: true},
				) // the point is that this dial must never happen
			},
		},
		"legacy TLS dialer": {
			DialTLS: func(network, addr string) (net.Conn, error) {
				return tls.Dial(
					network,
					addr,
					&tls.Config{InsecureSkipVerify: true},
				) // the point is that this dial must never happen
			},
		},
	}
	for name, base := range bases {
		t.Run(name, func(t *testing.T) {
			sig := newSigningFixture(t)
			client := homeClient(sig,
				foraconnect.WithGuardedBaseTransport(base),
				foraconnect.WithEndpointResolver(fixedEndpoint{endpoint: "https://localhost:1"}),
			)

			// Port named on both sides so the routing check passes and the dial is
			// actually attempted; see the sibling test above.
			_, err := client.ReportUsage(context.Background(), &forav1.UsageReport{
				Exchange:      "localhost:1",
				TransactionId: "txn-1",
			})
			if reason := helpers.RefusalReason(err); reason != "address_refused" {
				t.Fatalf("error = %v (%q), want the guard still installed under the injected transport", err, reason)
			}
		})
	}
}

// The content fetch is the leg the SDK's own contract names — it "dials only
// through the SSRF-guarded client" — and it shares the same base-transport seam,
// so it inherits the same bypass. A delivery URL names a host another party
// chose, and the request carries a live proof of possession of the agent key, so
// this is the leg where a bypass costs the most.
func TestFetch_GuardSurvivesACallerSuppliedTLSDialer(t *testing.T) {
	sig := newSigningFixture(t)
	content := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("internal bytes"))
	}))
	defer content.Close()
	tlsCfg := content.Client().Transport.(*http.Transport).TLSClientConfig

	client := agentClient(sig,
		foraconnect.WithGuardedBaseTransport(&http.Transport{
			TLSClientConfig: tlsCfg,
			DialTLSContext: func(_ context.Context, network, addr string) (net.Conn, error) {
				return tls.Dial(network, addr, tlsCfg)
			},
		}),
	)

	_, err := client.Fetch(context.Background(), content.URL+"/doc")
	if err == nil {
		t.Fatal("a bound fetch reached a loopback delivery host — the dial guard was bypassed")
	}
	if reason := helpers.RefusalReason(err); reason != "address_refused" {
		t.Errorf("error = %v (%q), want the dial-time address guard's address_refused", err, reason)
	}
}

// The base a caller hands over is read, never written. Both legs that take it, the
// offer-derived RPCs and the delivery fetch, build their transport from a copy:
// dropping its proxy and replacing its root set with WithRootCAs's pool happen on
// that copy, so the caller's own transport, which it may use elsewhere, keeps both.
func TestNewClient_LeavesTheCallerSuppliedTransportUnchanged(t *testing.T) {
	sig := newSigningFixture(t)
	proxy, _ := url.Parse("http://proxy.invalid:3128")
	// WithRootCAs's pool holds a certificate: a pool that holds none is refused before
	// any transport is built, so it would leave the base untouched for another reason.
	callerRoots, sdkRoots := x509.NewCertPool(), x509.NewCertPool()
	issuer := httptest.NewTLSServer(http.NotFoundHandler())
	issuer.Close()
	sdkRoots.AddCert(issuer.Certificate())
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: callerRoots}
	base := &http.Transport{Proxy: http.ProxyURL(proxy), TLSClientConfig: tlsCfg}

	homeClient(sig,
		foraconnect.WithGuardedBaseTransport(base),
		foraconnect.WithRootCAs(sdkRoots),
	)

	if base.TLSClientConfig != tlsCfg || tlsCfg.RootCAs != callerRoots {
		t.Error("the caller's TLSClientConfig or its root set was replaced; the SDK must change only its copy")
	}
	if base.Proxy == nil {
		t.Fatal("the caller's Proxy was cleared; the SDK must drop it only from its copy")
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://exchange.test/", nil)
	if got, err := base.Proxy(req); err != nil || got.String() != proxy.String() {
		t.Errorf("the caller's Proxy now answers %v, %v; want %v", got, err, proxy)
	}
}

// The client re-checks the endpoint an INJECTED resolver hands back, and it
// applies the whole rule — not the half of it that is about hosts.
//
// Credentials in the authority are the half that is easy to lose: the host
// comparison reads the host and ignores any user:password before it, so an
// endpoint carrying them passes an anchoring check and then has net/http stamp an
// Authorization header the SDK never chose, on a leg that already carries the
// agent's own signature. The resolver refuses this; so must the client, because
// the resolver is a seam a caller can replace.
func TestReportUsage_RefusesAnInjectedEndpointCarryingUserinfo(t *testing.T) {
	sig := newSigningFixture(t)
	client := homeClient(sig,
		// Anchored to the domain, so only the userinfo arm can refuse it.
		foraconnect.WithEndpointResolver(fixedEndpoint{
			endpoint: "http://agent:s3cret@exchange.test",
		}),
	)

	_, err := client.ReportUsage(context.Background(), &forav1.UsageReport{
		Exchange:      "exchange.test",
		TransactionId: "txn-1",
	})
	if err == nil {
		t.Fatal("a signed report to an endpoint carrying credentials must be refused")
	}
	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) {
		t.Fatalf("error = %v, want a CallError", err)
	}
	if cerr.Kind != foraconnect.CallNotSent {
		t.Errorf("kind = %v, want CallNotSent — nothing left the process", cerr.Kind)
	}
	if !strings.Contains(err.Error(), "userinfo") {
		t.Errorf("error = %v, want it to name the credential as the reason", err)
	}
	// The refusal must not echo the credential it refused.
	if strings.Contains(err.Error(), "s3cret") {
		t.Errorf("the refusal leaked the credential: %v", err)
	}
}

// A plaintext endpoint is refused before anything is dialed, by the https check of the
// guarded leg itself: a report carries a signature, and no option puts a transport in
// place of that leg, so nothing a caller supplies can carry it over plaintext. The
// endpoint is a loopback origin anchored to the domain, which counts the connections it
// accepts, so the test sees that nothing was dialed; the refusal carries the scheme
// check's token, and the client reports the leg unreachable.
func TestReportUsage_RefusesAPlaintextEndpointBeforeDialing(t *testing.T) {
	origin := recorder.StartOrigin(t)
	host := strings.TrimPrefix(origin.URL, "http://")
	client := homeClient(newSigningFixture(t),
		foraconnect.WithEndpointResolver(fixedEndpoint{endpoint: origin.URL}))

	_, err := client.ReportUsage(context.Background(), &forav1.UsageReport{
		Exchange:      host,
		TransactionId: "txn-1",
	})
	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) {
		t.Fatalf("error = %v, want a CallError", err)
	}
	if reason := helpers.RefusalReason(err); reason != "scheme_refused" {
		t.Fatalf("error = %v (%q), want the https check of the guarded leg to refuse the plaintext endpoint",
			err, reason)
	}
	if cerr.Kind != foraconnect.CallUnreachable {
		t.Errorf("kind = %s, want unreachable", cerr.Kind)
	}
	if n := origin.Accepted(); n != 0 {
		t.Errorf("the plaintext endpoint accepted %d connections; the refusal comes before any dial", n)
	}
}

// The accessors a caller is told to branch on, exercised directly: they are the
// public face of the type and were entirely uncovered.
func TestCallError_Accessors(t *testing.T) {
	cause := errors.New("underlying")
	full := &foraconnect.CallError{
		Kind: foraconnect.CallRefused, Op: "report usage",
		Status: http.StatusForbidden, Reason: "pop_expired", Err: cause,
	}
	msg := full.Error()
	for _, want := range []string{"report usage", "refused", "Forbidden", "pop_expired", "underlying"} {
		if !strings.Contains(msg, want) {
			t.Errorf("Error() = %q, want it to mention %q", msg, want)
		}
	}
	if !errors.Is(full, cause) {
		t.Error("Unwrap must keep the cause reachable")
	}
	if got := full.ReasonOf(); got != "pop_expired" {
		t.Errorf("ReasonOf() = %q, want the peer's own token", got)
	}

	// With no token from the peer, the class the SDK owns is the fallback.
	bare := &foraconnect.CallError{Kind: foraconnect.CallNotSent, Op: "dispute"}
	if got := bare.ReasonOf(); got != "not_sent" {
		t.Errorf("ReasonOf() = %q, want the failure class as the fallback", got)
	}
	if got := foraconnect.CallErrorKind(99).String(); got != "unknown" {
		t.Errorf("an unnamed kind renders as %q, want \"unknown\"", got)
	}
	// A status net/http does not know renders as the bare number rather than a
	// truncated-looking "(HTTP 599 )".
	odd := &foraconnect.CallError{Kind: foraconnect.CallRefused, Op: "fetch", Status: 599}
	if !strings.Contains(odd.Error(), "(HTTP 599)") {
		t.Errorf("Error() = %q, want the bare status number", odd.Error())
	}
}
