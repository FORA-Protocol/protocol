//go:build peernet

package connect_test

// The verbs that route to the Exchange a request names, and the delivery fetch, against
// live peers on the peer network.

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/loopback"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"
)

func TestPeerReportUsage_RoutesThroughTheIssuingExchangesOwnManifest(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &groupExchange{}
	peer, wkHits := exchangePeer(t, sig, origin)
	domain := peer.Host

	client := peerClient(peer, sig)

	report := &forav1.UsageReport{
		Exchange:      domain,
		TransactionId: "txn-1",
		Usage:         &forav1.Usage{Function: []string{"ai-input"}},
	}
	resp, err := client.ReportUsage(context.Background(), report)
	if err != nil {
		t.Fatalf("ReportUsage: %v", err)
	}
	if resp.GetReportId() != "report-1" {
		t.Errorf("report id = %q", resp.GetReportId())
	}
	if origin.gotReport.GetVer() != helpers.ProtocolVersion {
		t.Errorf("ver = %q, want it stamped from the one constant", origin.gotReport.GetVer())
	}
	if origin.gotReport.GetIdempotencyKey() == "" {
		t.Error("a fresh idempotency key must be minted by default")
	}
	// The caller's message crossed a package boundary as an argument, not a buffer.
	if report.GetVer() != "" || report.GetIdempotencyKey() != "" {
		t.Errorf("the caller's report was mutated: %+v", report)
	}
	// A second report to the same Exchange reuses the cached manifest.
	if _, err = client.ReportUsage(context.Background(), report); err != nil {
		t.Fatalf("second ReportUsage: %v", err)
	}
	if n := wkHits.Load(); n != 1 {
		t.Errorf("well-known fetched %d times, want it cached per host", n)
	}
}

func TestPeerDispute_RoutesLikeAReportAndStampsTheEnvelope(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &groupExchange{}
	peer, _ := exchangePeer(t, sig, origin)
	domain := peer.Host

	client := peerClient(peer, sig)

	req := &forav1.DisputeRequest{
		TransactionId: "txn-1",
		ReportId:      "report-1",
		Exchange:      domain,
		Reason:        forav1.DisputeReason_DISPUTE_REASON_DELIVERY_FAILED,
	}
	resp, err := client.Dispute(context.Background(), req,
		foraconnect.WithIdempotencyKey("pinned"))
	if err != nil {
		t.Fatalf("Dispute: %v", err)
	}
	if resp.GetDisputeId() != "dispute-1" {
		t.Errorf("dispute id = %q", resp.GetDisputeId())
	}
	if origin.gotDispute.GetIdempotencyKey() != "pinned" {
		t.Errorf("idempotency key = %q, want the pinned one", origin.gotDispute.GetIdempotencyKey())
	}
	if origin.gotDispute.GetVer() != helpers.ProtocolVersion {
		t.Errorf("ver = %q", origin.gotDispute.GetVer())
	}
	if req.GetVer() != "" || req.GetIdempotencyKey() != "" {
		t.Errorf("the caller's request was mutated: %+v", req)
	}
}

func TestPeerFetch_PresentsTheProofAndSurfacesATypedRefusal(t *testing.T) {
	sig := newSigningFixture(t)

	content := peernet.Answering(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("refuse") == "1" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"reason":"pop_expired"}`))
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("licensed bytes"))
	})

	client := peerClient(content, sig)
	got, err := client.Fetch(context.Background(), content.URL+"/doc?agent_id=tp")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if string(got.Body) != "licensed bytes" || got.MIMEType != "text/plain" {
		t.Errorf("content = %+v", got)
	}
	if seen := content.Received(t); seen.Header.Get(helpers.AgentKeyHeader) == "" || seen.Header.Get("Signature") == "" {
		t.Error("the fetch presented no proof of possession")
	}

	// A refusal the edge names in its own vocabulary reaches the caller as the
	// SAME typed reason an RPC refusal would, through the same accessor.
	_, err = client.Fetch(context.Background(), content.URL+"/doc?refuse=1")
	assertTheEdgesRefusalIsTyped(t, err)
}

// WithRequestIDFunc reaches the DELIVERY leg, not only the RPC legs.
//
// The two RPC legs correlate through an interceptor; a delivery fetch is a plain
// GET that never reaches one, so the option had to be threaded to the fetcher
// separately. A caller that passes one mint reasonably expects one id across every
// leg of a call, and a delivery edge that mints its own when the header is absent
// is where the gap surfaces — as two log lines under two ids and nothing joining
// them.
func TestPeerFetch_CarriesTheClientsCorrelationID(t *testing.T) {
	content := peernet.Replying(t, loopback.Answer{Body: "licensed bytes"})
	client := peerClient(content, newSigningFixture(t),
		foraconnect.WithRequestIDFunc(func() string { return "req-from-the-caller" }))

	if _, err := client.Fetch(context.Background(), content.URL+"/doc?agent_id=tp"); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if got := content.Received(t).Header.Get(helpers.RequestIDHeader); got != "req-from-the-caller" {
		t.Errorf("%s = %q, want the client's own mint", helpers.RequestIDHeader, got)
	}
}

// And with no mint configured the leg still correlates: the client falls back to
// the same default source the RPC legs use, so the id is present rather than left
// for the edge to invent.
func TestPeerFetch_CorrelatesEvenWithNoMintConfigured(t *testing.T) {
	content := peernet.Replying(t, loopback.Answer{Body: "bytes"})
	client := peerClient(content, newSigningFixture(t))

	if _, err := client.Fetch(context.Background(), content.URL+"/doc?agent_id=tp"); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if content.Received(t).Header.Get(helpers.RequestIDHeader) == "" {
		t.Errorf("%s is empty; the client must fall back to the default mint", helpers.RequestIDHeader)
	}
}

// A manifest advertising an unrelated host is refused before anything is sent: the case
// anchoring exists for.
//
// The advertised name is a foreign hostname rather than another peer: anchoring compares
// hostnames, and every peer of a run is served under the same name, so two peers are the
// same host by the rule under test. A refusal must be driven by a genuinely different
// NAME, which is also the production shape.
func TestPeerReportUsage_RefusesAnEndpointOnAnotherHostWithoutSending(t *testing.T) {
	var hits atomic.Int64
	advertised := func() string { return "http://evil.invalid/v1" }
	peer := peernet.Answering(t, selfAdvertising(advertised, http.NotFoundHandler(), nil, &hits).ServeHTTP)
	_, err := peerClient(peer, newSigningFixture(t)).
		ReportUsage(context.Background(), &forav1.UsageReport{Exchange: peer.Host, TransactionId: "txn-1"})
	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallNotSent {
		t.Fatalf("error = %v, want a CallNotSent CallError", err)
	}
	peer.Reached(t, helpers.WellKnownPath, err)
	if paths := peer.Paths(); len(paths) != 1 {
		t.Errorf("the peer received %v, want the manifest read alone", paths)
	}
}

// assertTheEdgesRefusalIsTyped fails unless err carries the typed reason an edge's
// pop_expired refusal promotes to, under the delivery edge's own domain.
func assertTheEdgesRefusalIsTyped(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected the edge refusal to surface")
	}
	detail, ok := foraconnect.ErrorDetailFrom(err)
	if !ok {
		t.Fatalf("no typed detail on a refused fetch: %v", err)
	}
	if got := detail.GetRetrievalAuthFailure().GetReason(); got !=
		forav1.RetrievalAuthFailureReason_RETRIEVAL_AUTH_FAILURE_REASON_PROOF_EXPIRED {
		t.Errorf("typed reason = %v, want PROOF_EXPIRED", got)
	}
	// The domain names the failing SURFACE, not the fetched URL: it is a grouping
	// key for tooling, and a per-URL value has unbounded cardinality and groups
	// nothing. Asserted as the exact value the cross-language error-detail corpus
	// uses, so a change here has to be a deliberate one.
	if got := detail.GetDomain(); got != "fora.v1.Edge" {
		t.Errorf("detail domain = %q, want the delivery edge as the failing surface", got)
	}
}
