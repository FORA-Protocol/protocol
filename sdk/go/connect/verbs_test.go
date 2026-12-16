package connect_test

import (
	"context"
	"net"
	"strings"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// The four verbs this SDK was missing, plus the two shipped ones it had to fix,
// driven through the outermost public surface: an SDK-built client over real HTTP
// to a real Connect handler running the SDK's own server verify face.

// ---------------------------------------------------------------------------
// Origins
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Discover: the two offer representations
// ---------------------------------------------------------------------------

// A grouped answer keeps every URI, including the ones that yielded nothing —
// which is the whole reason the result is grouped. A refused URI has no offer to
// carry it back, so flattening would erase it entirely.
func TestDiscover_KeepsPerURIGroupsAndReasons(t *testing.T) {
	sig := newSigningFixture(t)
	offers := newOfferFixture(t)
	srv := serveExchange(t, sig, &groupExchange{groups: []*forav1.OfferGroup{
		{Uri: "https://site.test/a", Offers: []*forav1.Offer{offers.good}},
		{
			Uri:           "https://site.test/b",
			AbsenceReason: absenceReason(forav1.OfferAbsenceReason_OFFER_ABSENCE_REASON_TEMPORARILY_UNAVAILABLE),
		},
		{
			Uri:                "https://site.test/c",
			AbsenceReason:      absenceReason(forav1.OfferAbsenceReason_OFFER_ABSENCE_REASON_RESTRICTION_FILTERED),
			RestrictionFilters: []forav1.RestrictionKind{forav1.RestrictionKind_RESTRICTION_KIND_GEOGRAPHY},
		},
	}})
	client := sig.agentClient(srv, foraconnect.WithOfferKey(vectorio.ExchangeHost, offers.exchangePub))

	res := discoverAll(t, client)
	if len(res.Groups) != 3 {
		t.Fatalf("want a group per requested URI, got %d", len(res.Groups))
	}
	if got := res.Groups[0].URI; got != "https://site.test/a" {
		t.Errorf("group 0 URI = %q", got)
	}
	if len(res.Groups[0].Verified) != 1 {
		t.Errorf("group 0 must carry its verified offer, got %d", len(res.Groups[0].Verified))
	}
	// The reason is an ANSWER: the agent can tell "retry later" from "give up"
	// only because the reason survived.
	if res.Groups[1].AbsenceReason == nil ||
		*res.Groups[1].AbsenceReason != forav1.OfferAbsenceReason_OFFER_ABSENCE_REASON_TEMPORARILY_UNAVAILABLE {
		t.Errorf("group 1 absence reason = %v, want TEMPORARILY_UNAVAILABLE", res.Groups[1].AbsenceReason)
	}
	if len(res.Groups[2].RestrictionFilters) != 1 {
		t.Errorf("group 2 must carry the filtered axis, got %v", res.Groups[2].RestrictionFilters)
	}
	if res.Exchange != vectorio.ExchangeHost {
		t.Errorf("Exchange = %q, want the responding Exchange", res.Exchange)
	}
}

// A responder that populates BOTH representations must not have its offers
// counted twice: the flat list mirrors the grouped one.
func TestDiscover_GroupsWinOverTheFlatMirrorWithoutDoubleCounting(t *testing.T) {
	sig := newSigningFixture(t)
	offers := newOfferFixture(t)
	srv := serveExchange(t, sig, &groupExchange{
		groups: []*forav1.OfferGroup{{Uri: "https://site.test/a", Offers: []*forav1.Offer{offers.good}}},
		flat:   []*forav1.Offer{offers.good}, // the same offer, mirrored
	})
	client := sig.agentClient(srv, foraconnect.WithOfferKey(vectorio.ExchangeHost, offers.exchangePub))

	res := discoverAll(t, client)
	if n := len(res.Verified()); n != 1 {
		t.Fatalf("the mirrored offer must be counted once, got %d", n)
	}
	if len(res.Groups) != 1 || res.Groups[0].URI != "https://site.test/a" {
		t.Errorf("groups must win over the flat mirror, got %+v", res.Groups)
	}
}

// A responder that sends only the flat list still works, and a single-URI query
// lets the SDK attribute it. A multi-URI query does not, and the SDK does not
// invent an attribution the wire never made.
func TestDiscover_FlatFallback(t *testing.T) {
	sig := newSigningFixture(t)
	offers := newOfferFixture(t)
	srv := serveExchange(t, sig, &groupExchange{flat: []*forav1.Offer{offers.good}})
	client := sig.agentClient(srv, foraconnect.WithOfferKey(vectorio.ExchangeHost, offers.exchangePub))

	single, err := client.Discover(context.Background(),
		stack.ValidQueryFor("https://site.test/a"))
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(single.Groups) != 1 || single.Groups[0].URI != "https://site.test/a" {
		t.Errorf("a single-URI flat answer takes that URI, got %+v", single.Groups)
	}
	multi, err := client.Discover(context.Background(),
		stack.ValidQueryFor("https://site.test/a", "https://site.test/b"))
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(multi.Groups) != 1 || multi.Groups[0].URI != "" {
		t.Errorf("a multi-URI flat answer carries no attribution, got %+v", multi.Groups)
	}
}

// ---------------------------------------------------------------------------
// Execute: the acceptance the shipped verb never sent
// ---------------------------------------------------------------------------

// A purchase must carry the requester and a detached acceptance that VERIFIES —
// an Exchange checks it, so a request without one can only ever be refused.
func TestExecute_SendsRequesterAndAVerifyingAcceptance(t *testing.T) {
	sig := newSigningFixture(t)
	offers := newOfferFixture(t)
	origin := &groupExchange{groups: []*forav1.OfferGroup{
		{Uri: "https://site.test/a", Offers: []*forav1.Offer{offers.good}},
	}}
	srv := serveExchange(t, sig, origin)

	// One key signs the transport, the acceptance and any later fetch proof — the
	// protocol carries a single agent identity, so the test uses a single key and
	// verifies the acceptance against its public half.
	client := sig.agentClient(srv, foraconnect.WithOfferKey(vectorio.ExchangeHost, offers.exchangePub))
	res := discoverAll(t, client)
	verified := res.Verified()[0]

	execOrigin := &recordingExecute{}
	execSrv := serveExchange(t, sig, execOrigin)
	execClient := sig.agentClient(execSrv)
	if _, err := execClient.Execute(context.Background(), verified,
		foraconnect.WithIdempotencyKey("pinned-key")); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	got := execOrigin.req
	if got.GetRequester().GetId() != harness.Requester().GetId() {
		t.Errorf("requester = %+v, want the configured identity", got.GetRequester())
	}
	item := got.GetItems()[0]
	if item.GetAgentAcceptance().GetSignatureAlgorithm() != helpers.AcceptanceSignatureAlgorithm {
		t.Errorf("acceptance algorithm = %q", item.GetAgentAcceptance().GetSignatureAlgorithm())
	}
	if err := helpers.VerifyOfferAcceptance(
		item.GetOffer(), got.GetRequester(), got.GetIdempotencyKey(),
		item.GetAgentAcceptance().GetSignature(), sig.pub,
	); err != nil {
		t.Errorf("the acceptance an Exchange would check does not verify: %v", err)
	}
	// The request-level acceptance travels beside the per-item one, and the
	// receiving Exchange checks it as the complete in-order projection for
	// itself — so the test verifies exactly what that Exchange would.
	ra := got.GetAgentRequestAcceptance()
	if ra.GetSignatureAlgorithm() != helpers.AcceptanceSignatureAlgorithm {
		t.Errorf("request-acceptance algorithm = %q", ra.GetSignatureAlgorithm())
	}
	if _, err := helpers.VerifyRequestAcceptanceProjection(got, ra, vectorio.ExchangeHost, sig.pub); err != nil {
		t.Errorf("the request acceptance an Exchange would check does not verify: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Resolve: the broker face
// ---------------------------------------------------------------------------

func TestBrokerResolve_SplitsThroughTheSameVerifier(t *testing.T) {
	sig := newSigningFixture(t)
	offers := newOfferFixture(t)
	srv := serveBroker(t, sig, &stubBroker{groups: []*forav1.OfferGroup{{
		Uri:    "https://site.test/a",
		Offers: []*forav1.Offer{offers.good, offers.doctored},
	}}})

	broker := brokerClient(srv, sig, foraconnect.WithOfferKey(vectorio.ExchangeHost, offers.exchangePub))
	res, err := broker.Resolve(context.Background(),
		&forav1.DiscoveryRequest{Ver: helpers.ProtocolVersion})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	// A relayed offer is exactly the case the fail-closed rule exists for: the
	// Broker forwards offers it did not mint.
	if len(res.Groups) != 1 {
		t.Fatalf("want one group, got %d", len(res.Groups))
	}
	if len(res.Groups[0].Verified) != 1 || len(res.Groups[0].Rejected) != 1 {
		t.Errorf("want the doctored offer rejected in its own group, got %d verified / %d rejected",
			len(res.Groups[0].Verified), len(res.Groups[0].Rejected))
	}
}

// A resolve that finds nothing is a successful answer carrying a typed reason,
// never an error.
func TestBrokerResolve_WholeCallRefusalIsAnAnswer(t *testing.T) {
	sig := newSigningFixture(t)
	srv := serveBroker(t, sig,
		&stubBroker{absence: absenceReason(forav1.OfferAbsenceReason_OFFER_ABSENCE_REASON_NOT_AUTHORIZED)})
	broker := brokerClient(srv, sig)
	res, err := broker.Resolve(context.Background(),
		&forav1.DiscoveryRequest{Ver: helpers.ProtocolVersion})
	if err != nil {
		t.Fatalf("a refusal must not be raised as an error: %v", err)
	}
	if res.AbsenceReason == nil ||
		*res.AbsenceReason != forav1.OfferAbsenceReason_OFFER_ABSENCE_REASON_NOT_AUTHORIZED {
		t.Errorf("whole-call absence reason = %v, want NOT_AUTHORIZED", res.AbsenceReason)
	}
	if len(res.Groups) != 0 {
		t.Errorf("a refusal carries no groups, got %d", len(res.Groups))
	}
}

// A Broker resolves who is asking from the requester and declines a request that
// names none, so the client refuses it HERE rather than spending a round trip to
// be told — and names the remedy, which a relayed "requester required" cannot.
// Execute refuses the same way and that arm is covered; without this one the
// whole check could be deleted with every test still green.
func TestBrokerResolve_RefusesARequesterlessRequestLocally(t *testing.T) {
	sig := newSigningFixture(t)
	srv := serveBroker(t, sig, &stubBroker{})

	// Every option the face uses, with the requester removed.
	broker := brokerClient(srv, sig, foraconnect.WithRequester(nil))
	_, err := broker.Resolve(context.Background(),
		&forav1.DiscoveryRequest{Ver: helpers.ProtocolVersion})

	// CallMalformed: the request is unsendable, not refused.
	wantCallError(t, err, foraconnect.CallMalformed)
	if !strings.Contains(err.Error(), "WithRequester") {
		t.Errorf("the refusal must name the remedy, got %q", err)
	}
	if n := srv.Connections(); n != 0 {
		t.Errorf("the Broker accepted %d connection(s); this refusal must be local", n)
	}
}

// ---------------------------------------------------------------------------
// ReportUsage: offer-driven routing and the checks before the send
// ---------------------------------------------------------------------------

func TestReportUsage_RoutesThroughTheIssuingExchangesOwnManifest(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &groupExchange{}
	ex := selfAdvertisingExchange(t, sig, origin)
	client := sig.agentClient(ex.Peer)

	report := &forav1.UsageReport{
		Exchange:      ex.Host,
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
	if n := ex.ManifestHits(); n != 1 {
		t.Errorf("well-known fetched %d times, want it cached per host", n)
	}
}

// Every routing refusal happens before anything is sent, and says so: a caller
// must be able to tell "we refused to dial it" from "it did not answer".
func TestReportUsage_RefusesUnroutableAddressesWithoutSending(t *testing.T) {
	cross := crossHost(t)
	tests := map[string]string{
		"no exchange on the report": "",
		"scheme is not a bare host": "https://exchange.test",
		"path is not a bare host":   "exchange.test/reports",
		"query is not a bare host":  "exchange.test?x=1",
		"trailing colon":            "exchange.test:",
		// A manifest advertising an unrelated host — the case anchoring exists for.
		"endpoint on another host": cross.Host,
	}
	for name, domain := range tests {
		t.Run(name, func(t *testing.T) {
			err := reportUsage(context.Background(), t,
				&forav1.UsageReport{Exchange: domain, TransactionId: "txn-1"}, foraconnect.WithRootCAs(cross.Trust))
			if err == nil {
				t.Fatal("expected a refusal")
			}
			wantCallError(t, err, foraconnect.CallNotSent)
		})
	}
}

// TestReportUsage_ReadsTheExchangeHostAsTheWireCarriesIt: a routed call reads the
// Exchange's host with the wire's host rule (helpers.ParseHost) before it resolves
// the endpoint, whichever resolver it is given. A trailing root dot is a usable host
// that the wire refuses: with a resolver that answers the Exchange's own endpoint,
// which the dotted host anchors, the call is refused as invalid_host and nothing
// reaches the Exchange, while the same call to the host as the wire carries it does.
func TestReportUsage_ReadsTheExchangeHostAsTheWireCarriesIt(t *testing.T) {
	ex := stack.NewExchange(t)
	name, port, err := net.SplitHostPort(ex.Host)
	if err != nil {
		t.Fatal(err)
	}
	report := func(exchange string) error {
		return reportUsage(context.Background(), t, &forav1.UsageReport{Exchange: exchange, TransactionId: "txn-1"},
			foraconnect.WithRootCAs(ex.Trust), foraconnect.WithEndpointResolver(foraconnect.FixedEndpoint{Endpoint: ex.URL}))
	}
	err = report(net.JoinHostPort(name+".", port))
	_ = stack.Refused(t, err, "invalid_host")
	wantCallError(t, err, foraconnect.CallNotSent)
	if n := ex.Connections(); n != 0 {
		t.Fatalf("a report to a host with a trailing root dot opened %d connections to the Exchange", n)
	}
	_ = report(ex.Host)
	if ex.Connections() == 0 {
		t.Fatal("the control report to the Exchange's host never reached it")
	}
}

// ---------------------------------------------------------------------------
// Dispute
// ---------------------------------------------------------------------------

func TestDispute_RoutesLikeAReportAndStampsTheEnvelope(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &groupExchange{}
	ex := selfAdvertisingExchange(t, sig, origin)
	client := sig.agentClient(ex.Peer)

	req := &forav1.DisputeRequest{
		TransactionId: "txn-1",
		ReportId:      "report-1",
		Exchange:      ex.Host,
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

// The same vetting guards both verbs, so a dispute cannot be aimed at an
// unroutable address either. A dispute that names no recipient cannot be routed at
// all: the field is required on the wire, so this refusal happens before anything
// is signed or sent, the same shape ReportUsage has.
func TestDispute_RefusesWhatItCannotRoute(t *testing.T) {
	sig := newSigningFixture(t)
	client := sig.undialledClient()

	for name, req := range map[string]*forav1.DisputeRequest{
		"an unroutable address": {TransactionId: "txn-1", Exchange: "https://exchange.test"},
		"no recipient":          {TransactionId: "txn-1", ReportId: "report-1"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := client.Dispute(context.Background(), req)
			wantCallError(t, err, foraconnect.CallNotSent)
		})
	}
}

// ---------------------------------------------------------------------------
// Fetch
// ---------------------------------------------------------------------------
