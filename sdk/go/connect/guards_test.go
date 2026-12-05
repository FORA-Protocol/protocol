package connect_test

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// The transport guarantees the offer-derived leg claims, driven end to end.
//
// The verb tests reach their Exchanges as peers on the peer network, at addresses the
// guard passes. These leave the guard to refuse what it exists to refuse, a loopback
// or private address, and prove it bites.

// requireAddressRefused fails the test unless err is the SDK's address guard's refusal: its
// own message and its reason token. A blocked server, when there is one, must have accepted
// no connection.
func requireAddressRefused(t *testing.T, err error, blocked *harness.Blocked) {
	t.Helper()
	harness.RequireGuardRefusal(t, err, blocked)
	if reason := helpers.RefusalReason(err); reason != "address_refused" {
		t.Errorf("error = %v (%q), want the dial-time address guard's address_refused", err, reason)
	}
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
	client := sig.undialledClient(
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
	requireAddressRefused(t, callErrorFrom(t, err), nil)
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
	bases := map[string][]harness.BaseOption{
		"empty":             nil,
		"custom TLS dialer": {harness.BaseTLSDialer()}, // the point is that this dial must never happen
		"legacy TLS dialer": {harness.BaseLegacyTLSDialer()},
	}
	for name, opts := range bases {
		t.Run(name, func(t *testing.T) {
			base := harness.GuardedBase(t, opts...)
			sig := newSigningFixture(t)
			client := sig.undialledClient(
				foraconnect.WithGuardedBaseTransport(base),
				foraconnect.WithEndpointResolver(fixedEndpoint{endpoint: "https://localhost:1"}),
			)

			// Port named on both sides so the routing check passes and the dial is
			// actually attempted; see the sibling test above.
			_, err := client.ReportUsage(context.Background(), &forav1.UsageReport{
				Exchange:      "localhost:1",
				TransactionId: "txn-1",
			})
			requireAddressRefused(t, err, nil)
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
	content := harness.NewBlocked(t)

	client := sig.undialledClient(
		foraconnect.WithGuardedBaseTransport(harness.GuardedBase(t,
			harness.BaseRoots(content.Trust), harness.BaseTLSDialer())),
	)

	_, err := client.Fetch(context.Background(), content.URL+"/doc")
	requireAddressRefused(t, err, content)
}

// The base a caller hands over is read, never written. Both legs that take it, the
// offer-derived RPCs and the delivery fetch, build their transport from a copy:
// dropping its proxy and replacing its root set with WithRootCAs's pool happen on
// that copy, so the caller's own transport, which it may use elsewhere, keeps both.
func TestNewClient_LeavesTheCallerSuppliedTransportUnchanged(t *testing.T) {
	sig := newSigningFixture(t)
	const proxy = "http://proxy.invalid:3128"
	// WithRootCAs's pool holds a certificate: a pool that holds none is refused before
	// any transport is built, so it would leave the base untouched for another reason.
	callerRoots, sdkRoots := x509.NewCertPool(), harness.UnpresentedRoots(t)
	base := harness.GuardedBase(t, harness.BaseRoots(callerRoots), harness.BaseProxy(proxy))
	tlsCfg := base.TLSClientConfig

	sig.undialledClient(
		foraconnect.WithGuardedBaseTransport(base),
		foraconnect.WithRootCAs(sdkRoots),
	)

	if base.TLSClientConfig != tlsCfg || tlsCfg.RootCAs != callerRoots {
		t.Error("the caller's TLSClientConfig or its root set was replaced; the SDK must change only its copy")
	}
	if base.Proxy == nil {
		t.Fatal("the caller's Proxy was cleared; the SDK must drop it only from its copy")
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, vectorio.ExchangeURL+"/", nil)
	if got, err := base.Proxy(req); err != nil || got.String() != proxy {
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
	client := newSigningFixture(t).undialledClient(
		// Anchored to the domain, so only the userinfo arm can refuse it.
		foraconnect.WithEndpointResolver(fixedEndpoint{endpoint: "http://agent:s3cret@" + vectorio.ExchangeHost}),
	)

	_, err := client.ReportUsage(context.Background(), &forav1.UsageReport{
		Exchange:      vectorio.ExchangeHost,
		TransactionId: "txn-1",
	})
	if err == nil {
		t.Fatal("a signed report to an endpoint carrying credentials must be refused")
	}
	// CallNotSent: nothing left the process.
	wantCallError(t, err, foraconnect.CallNotSent)
	if !strings.Contains(err.Error(), "userinfo") {
		t.Errorf("error = %v, want it to name the credential as the reason", err)
	}
	// The refusal must not echo the credential it refused.
	if strings.Contains(err.Error(), "s3cret") {
		t.Errorf("the refusal leaked the credential: %v", err)
	}
}

// A FORA call is never legitimately redirected. Following one would re-sign the
// caller's request for a target the peer chose — after the endpoint check had
// already passed, which is the window that check exists to close.
func TestReportUsage_RefusesRedirectAndNeverContactsTheTarget(t *testing.T) {
	target := harness.NewPeer(t, harness.Named("publisher"))

	// The Exchange answers the RPC with a redirect to somewhere else.
	ex := stack.NewExchange(t)
	ex.Answer(harness.Redirect(target.URL + "/stolen"))

	err := reportUsage(context.Background(), t,
		&forav1.UsageReport{Exchange: ex.Host, TransactionId: "txn-1"}, foraconnect.WithRootCAs(ex.Trust))
	if err == nil {
		t.Fatal("expected the redirect to be refused")
	}
	if !strings.Contains(err.Error(), "never redirected") {
		t.Errorf("error = %v, want the redirect refusal", err)
	}
	if n := target.Connections(); n != 0 {
		t.Errorf("redirect target accepted %d connections; a signed call must never follow one", n)
	}
}

// A peer that answers and says no is a REFUSAL, and it reaches the caller as the
// same typed error the pre-send checks produce — one verb, one error type,
// however it failed. Before this the same method returned two unrelated types
// depending on where it failed.
func TestReportUsage_PeerRefusalIsATypedCallError(t *testing.T) {
	ex := stack.NewExchange(t)
	ex.Answer(harness.Bytes([]byte(`{"code":"permission_denied","message":"no"}`)).
		WithStatus(http.StatusForbidden).WithHeader("Content-Type", "application/json"))

	cerr, _ := reportUsageError(context.Background(), t, ex.Peer)
	if cerr.Kind != foraconnect.CallRefused {
		t.Errorf("kind = %v, want CallRefused for a peer that answered", cerr.Kind)
	}
	if cerr.ReasonOf() == "" {
		t.Error("a refusal must carry a machine-readable reason")
	}
}

// A plaintext endpoint is refused before anything is dialed, by the https check of the
// offer-derived leg: a report carries a signature, and that check stays above every
// transport the leg can have, the guarded one the client builds and a WithPeerTransport
// transport alike, so nothing a caller supplies can carry it over plaintext. The endpoint
// is a plaintext listener anchored to the domain, which counts the connections it accepts,
// so the test sees that nothing was dialed; the refusal carries the scheme check's token,
// and the client reports the leg unreachable.
func TestReportUsage_RefusesAPlaintextEndpointBeforeDialing(t *testing.T) {
	origin := harness.NewBlocked(t, harness.Plain())
	client := newSigningFixture(t).undialledClient(
		foraconnect.WithEndpointResolver(fixedEndpoint{endpoint: origin.URL}))

	_, err := client.ReportUsage(context.Background(), &forav1.UsageReport{
		Exchange:      origin.Host,
		TransactionId: "txn-1",
	})
	cerr := callErrorFrom(t, err)
	if reason := helpers.RefusalReason(err); reason != "scheme_refused" {
		t.Fatalf("error = %v (%q), want the https check of the guarded leg to refuse the plaintext endpoint",
			err, reason)
	}
	if cerr.Kind != foraconnect.CallUnreachable {
		t.Errorf("kind = %s, want unreachable", cerr.Kind)
	}
	if n := origin.Connections(); n != 0 {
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
