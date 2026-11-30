package connect_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	connectrpc "connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// The four verbs this SDK was missing, plus the two shipped ones it had to fix,
// driven through the outermost public surface: an SDK-built client over real HTTP
// to a real Connect handler running the SDK's own server verify face.

// ---------------------------------------------------------------------------
// Origins
// ---------------------------------------------------------------------------

// groupExchange serves a ResourceResponse in whichever offer representation a
// test needs, and records the report and dispute it received.
type groupExchange struct {
	forav1connect.UnimplementedExchangeServiceHandler
	groups []*forav1.OfferGroup
	flat   []*forav1.Offer

	gotReport  *forav1.UsageReport
	gotDispute *forav1.DisputeRequest
}

func (g *groupExchange) DiscoverResources(
	_ context.Context, _ *connectrpc.Request[forav1.ResourceQuery],
) (*connectrpc.Response[forav1.ResourceResponse], error) {
	return connectrpc.NewResponse(&forav1.ResourceResponse{
		Exchange:    "exchange.test",
		Offers:      g.flat,
		OfferGroups: g.groups,
	}), nil
}

func (g *groupExchange) ReportUsage(
	_ context.Context, req *connectrpc.Request[forav1.UsageReport],
) (*connectrpc.Response[forav1.UsageReportResponse], error) {
	g.gotReport = req.Msg
	return connectrpc.NewResponse(&forav1.UsageReportResponse{
		Ver: helpers.ProtocolVersion, ReportId: "report-1",
	}), nil
}

func (g *groupExchange) DisputeTransaction(
	_ context.Context, req *connectrpc.Request[forav1.DisputeRequest],
) (*connectrpc.Response[forav1.DisputeResponse], error) {
	g.gotDispute = req.Msg
	return connectrpc.NewResponse(&forav1.DisputeResponse{
		Ver: helpers.ProtocolVersion, DisputeId: proto.String("dispute-1"),
	}), nil
}

// stubBroker serves one DiscoveryResponse.
type stubBroker struct {
	forav1connect.UnimplementedBrokerServiceHandler
	groups  []*forav1.OfferGroup
	absence *forav1.OfferAbsenceReason
}

func (b *stubBroker) Resolve(
	_ context.Context, _ *connectrpc.Request[forav1.DiscoveryRequest],
) (*connectrpc.Response[forav1.DiscoveryResponse], error) {
	return connectrpc.NewResponse(&forav1.DiscoveryResponse{
		Ver: helpers.ProtocolVersion, OfferGroups: b.groups, AbsenceReason: b.absence,
	}), nil
}

func serveExchange(t *testing.T, sig signingFixture, svc forav1connect.ExchangeServiceHandler) *httptest.Server {
	t.Helper()
	path, h := foraserver.NewExchangeServiceHandler(svc, foraserver.WithKeyResolver(sig.resolver))
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func absenceReason(r forav1.OfferAbsenceReason) *forav1.OfferAbsenceReason { return &r }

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
	client := foraconnect.NewClient(
		srv.URL,
		foraconnect.WithSigner(
			sig.signer,
		),
		foraconnect.WithSignatureAgent("https://agent.test"),
		foraconnect.WithOfferKey(offers.exchangePub),
	)

	res, err := client.Discover(context.Background(), &forav1.ResourceQuery{})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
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
	if res.Exchange != "exchange.test" {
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
	client := foraconnect.NewClient(
		srv.URL,
		foraconnect.WithSigner(
			sig.signer,
		),
		foraconnect.WithSignatureAgent("https://agent.test"),
		foraconnect.WithOfferKey(offers.exchangePub),
	)

	res, err := client.Discover(context.Background(), &forav1.ResourceQuery{})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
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
	client := foraconnect.NewClient(
		srv.URL,
		foraconnect.WithSigner(
			sig.signer,
		),
		foraconnect.WithSignatureAgent("https://agent.test"),
		foraconnect.WithOfferKey(offers.exchangePub),
	)

	single, err := client.Discover(context.Background(),
		&forav1.ResourceQuery{Uris: []string{"https://site.test/a"}})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(single.Groups) != 1 || single.Groups[0].URI != "https://site.test/a" {
		t.Errorf("a single-URI flat answer takes that URI, got %+v", single.Groups)
	}
	multi, err := client.Discover(context.Background(),
		&forav1.ResourceQuery{Uris: []string{"https://site.test/a", "https://site.test/b"}})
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
	client := foraconnect.NewClient(srv.URL,
		foraconnect.WithSigner(sig.signer), foraconnect.WithSignatureAgent("https://agent.test"),
		foraconnect.WithOfferKey(offers.exchangePub),
		foraconnect.WithRequester(testRequester()),
	)
	res, err := client.Discover(context.Background(), &forav1.ResourceQuery{})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	verified := res.Verified()[0]

	execOrigin := &recordingExecute{}
	execSrv := serveExchange(t, sig, execOrigin)
	execClient := foraconnect.NewClient(execSrv.URL,
		foraconnect.WithSigner(sig.signer), foraconnect.WithSignatureAgent("https://agent.test"),
		foraconnect.WithRequester(testRequester()),
	)
	if _, err = execClient.Execute(context.Background(), verified,
		foraconnect.WithIdempotencyKey("pinned-key")); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	got := execOrigin.req
	if got.GetRequester().GetId() != testRequester().GetId() {
		t.Errorf("requester = %+v, want the configured identity", got.GetRequester())
	}
	item := got.GetItems()[0]
	if item.GetAgentAcceptance().GetSignatureAlgorithm() != helpers.AcceptanceSignatureAlgorithm {
		t.Errorf("acceptance algorithm = %q", item.GetAgentAcceptance().GetSignatureAlgorithm())
	}
	if err = helpers.VerifyOfferAcceptance(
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
	if _, err = helpers.VerifyRequestAcceptanceProjection(got, ra, "exchange.test", sig.pub); err != nil {
		t.Errorf("the request acceptance an Exchange would check does not verify: %v", err)
	}
}

// An offer that names no exchange cannot appear in a request-acceptance item
// (the item requires a recipient), so the client sends the request without the
// field instead of constructing an acceptance no verifier could accept.
func TestExecute_SkipsRequestAcceptanceWhenTheOfferNamesNoExchange(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingExecute{}
	srv := serveExchange(t, sig, origin)

	_, exchangePriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	offer := sampleOffer("offer-no-exchange")
	offer.Exchange = ""
	offerSig, err := helpers.SignOffer(exchangePriv, offer)
	if err != nil {
		t.Fatal(err)
	}
	offer.Signature = offerSig
	offer.SignatureAlgorithm = helpers.OfferSignatureAlgorithm

	client := foraconnect.NewClient(
		srv.URL,
		foraconnect.WithSigner(
			sig.signer,
		),
		foraconnect.WithSignatureAgent("https://agent.test"),
		foraconnect.WithRequester(testRequester()),
	)
	if _, err := client.Execute(context.Background(),
		core.RejectedOffer{Offer: offer}.Unsafe()); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if origin.req.GetAgentRequestAcceptance() != nil {
		t.Error("an exchange-less offer must not carry a request acceptance")
	}
}

// Every precondition refuses BEFORE anything leaves the process — an unsigned
// offer is reachable through the two named opt-outs, and an acceptance floating
// free of a concrete offer is meaningless.
func TestExecute_FailsClosedWithoutSendingAnything(t *testing.T) {
	sig := newSigningFixture(t)
	offers := newOfferFixture(t)
	origin := &recordingExecute{}
	srv := serveExchange(t, sig, origin)

	unsigned := core.RejectedOffer{Offer: sampleOffer("offer-unsigned")}.Unsafe()
	signedOffer := core.RejectedOffer{Offer: offers.good}.Unsafe()
	// Every acceptance names the requester, so a requester missing either half
	// cannot buy.
	noID := testRequester()
	noID.Id = ""
	noDomain := testRequester()
	noDomain.Domain = ""

	tests := map[string]struct {
		opts  []foraconnect.ClientOption
		offer core.VerifiedOffer
	}{
		"no requester": {
			[]foraconnect.ClientOption{
				foraconnect.WithSigner(sig.signer),
				foraconnect.WithSignatureAgent("https://agent.test"),
			},
			signedOffer,
		},
		"unsigned offer": {
			[]foraconnect.ClientOption{
				foraconnect.WithSigner(
					sig.signer,
				),
				foraconnect.WithSignatureAgent("https://agent.test"),
				foraconnect.WithRequester(testRequester()),
			},
			unsigned,
		},
		"requester with no id": {
			[]foraconnect.ClientOption{
				foraconnect.WithSigner(
					sig.signer,
				),
				foraconnect.WithSignatureAgent("https://agent.test"),
				foraconnect.WithRequester(noID),
			},
			signedOffer,
		},
		"requester with no domain": {
			[]foraconnect.ClientOption{
				foraconnect.WithSigner(
					sig.signer,
				),
				foraconnect.WithSignatureAgent("https://agent.test"),
				foraconnect.WithRequester(noDomain),
			},
			signedOffer,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			client := foraconnect.NewClient(srv.URL, tc.opts...)
			_, err := client.Execute(context.Background(), tc.offer)
			var cerr *foraconnect.CallError
			if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallMalformed {
				t.Fatalf("error = %v, want a CallError of kind %v", err, foraconnect.CallMalformed)
			}
			if origin.req != nil {
				t.Error("the origin was contacted; the refusal must be local")
			}
		})
	}
}

type recordingExecute struct {
	forav1connect.UnimplementedExchangeServiceHandler
	req *forav1.TransactionRequest
}

func (r *recordingExecute) ExecuteTransaction(
	_ context.Context, req *connectrpc.Request[forav1.TransactionRequest],
) (*connectrpc.Response[forav1.TransactionResponse], error) {
	r.req = req.Msg
	return connectrpc.NewResponse(&forav1.TransactionResponse{Ver: helpers.ProtocolVersion}), nil
}

// ---------------------------------------------------------------------------
// Resolve: the broker face
// ---------------------------------------------------------------------------

func TestBrokerResolve_SplitsThroughTheSameVerifier(t *testing.T) {
	sig := newSigningFixture(t)
	offers := newOfferFixture(t)
	path, h := foraserver.NewBrokerServiceHandler(
		&stubBroker{groups: []*forav1.OfferGroup{{
			Uri:    "https://site.test/a",
			Offers: []*forav1.Offer{offers.good, offers.doctored},
		}}},
		foraserver.WithKeyResolver(sig.resolver),
	)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	broker := foraconnect.NewBrokerClient(
		srv.URL,
		foraconnect.WithSigner(
			sig.signer,
		),
		foraconnect.WithSignatureAgent("https://agent.test"),
		foraconnect.WithOfferKey(offers.exchangePub),
		foraconnect.WithRequester(testRequester()),
	)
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
	path, h := foraserver.NewBrokerServiceHandler(
		&stubBroker{absence: absenceReason(forav1.OfferAbsenceReason_OFFER_ABSENCE_REASON_NOT_AUTHORIZED)},
		foraserver.WithKeyResolver(sig.resolver),
	)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	broker := foraconnect.NewBrokerClient(
		srv.URL,
		foraconnect.WithSigner(sig.signer),
		foraconnect.WithSignatureAgent("https://agent.test"),
		foraconnect.WithRequester(testRequester()),
	)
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
	var hits atomic.Int64
	path, h := foraserver.NewBrokerServiceHandler(
		&stubBroker{}, foraserver.WithKeyResolver(sig.resolver))
	mux := http.NewServeMux()
	mux.Handle(path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		h.ServeHTTP(w, r)
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Every option the face uses EXCEPT WithRequester.
	broker := foraconnect.NewBrokerClient(
		srv.URL,
		foraconnect.WithSigner(sig.signer),
		foraconnect.WithSignatureAgent("https://agent.test"),
	)
	_, err := broker.Resolve(context.Background(),
		&forav1.DiscoveryRequest{Ver: helpers.ProtocolVersion})

	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) {
		t.Fatalf("error = %v, want a CallError", err)
	}
	if cerr.Kind != foraconnect.CallMalformed {
		t.Errorf("kind = %v, want CallMalformed — the request is unsendable, not refused", cerr.Kind)
	}
	if !strings.Contains(err.Error(), "WithRequester") {
		t.Errorf("the refusal must name the remedy, got %q", err)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("the Broker was contacted %d time(s); this refusal must be local", n)
	}
}

// ---------------------------------------------------------------------------
// ReportUsage: offer-driven routing and the checks before the send
// ---------------------------------------------------------------------------

// Every routing refusal happens before anything is sent, and says so: a caller
// must be able to tell "we refused to dial it" from "it did not answer".
func TestReportUsage_RefusesUnroutableAddressesWithoutSending(t *testing.T) {
	sig := newSigningFixture(t)

	tests := map[string]string{
		"no exchange on the report": "",
		"scheme is not a bare host": "https://exchange.test",
		"path is not a bare host":   "exchange.test/reports",
		"query is not a bare host":  "exchange.test?x=1",
		"trailing colon":            "exchange.test:",
	}
	for name, domain := range tests {
		t.Run(name, func(t *testing.T) {
			client := homeClient(sig)
			report := &forav1.UsageReport{TransactionId: "txn-1"}
			if domain != "" {
				report.Exchange = domain
			}
			_, err := client.ReportUsage(context.Background(), report)
			if err == nil {
				t.Fatal("expected a refusal")
			}
			var cerr *foraconnect.CallError
			if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallNotSent {
				t.Fatalf("error = %v, want a CallNotSent CallError", err)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Dispute
// ---------------------------------------------------------------------------

// The same vetting guards both verbs, so a dispute cannot be aimed at an
// unroutable address either.
func TestDispute_SharesTheRoutingRefusals(t *testing.T) {
	sig := newSigningFixture(t)
	client := homeClient(sig)

	_, err := client.Dispute(context.Background(),
		&forav1.DisputeRequest{TransactionId: "txn-1", Exchange: "https://exchange.test"})
	assertNotSent(t, err)
}

// A dispute that names no recipient cannot be routed at all. The field is
// required on the wire, so this refusal happens before anything is signed or
// sent — the same shape ReportUsage already had, now reachable for disputes too.
func TestDispute_RefusesAnUnaddressedRequest(t *testing.T) {
	sig := newSigningFixture(t)
	client := homeClient(sig)

	_, err := client.Dispute(context.Background(),
		&forav1.DisputeRequest{TransactionId: "txn-1", ReportId: "report-1"})
	assertNotSent(t, err)
}

// ---------------------------------------------------------------------------
// Fetch
// ---------------------------------------------------------------------------

// A client that can buy but was never given the public half of its agent key
// cannot fetch, and says so rather than presenting a proof the edge will refuse.
func TestFetch_RefusesWithoutTheAgentPublicKey(t *testing.T) {
	sig := newSigningFixture(t)
	client := homeClient(sig)

	_, err := client.Fetch(context.Background(), "http://cdn.invalid/doc")
	var cerr *foraconnect.CallError
	if !errors.As(err, &cerr) || cerr.Kind != foraconnect.CallNotSignable {
		t.Fatalf("error = %v, want a CallNotSignable CallError", err)
	}
}

// ---------------------------------------------------------------------------
// Signature-Agent: the directory a peer resolves the caller's key from
// ---------------------------------------------------------------------------

// The configured directory must reach the WIRE, covered by the signature, as the
// signature's own Signature-Agent dictionary member. A peer resolves the caller's
// key in the directory that member names, so asserting the option sets a field
// would prove nothing: what matters is the bytes that leave.
func TestWithSignatureAgent_ReachesTheWireCovered(t *testing.T) {
	const dir = "https://agent.example"
	sig := newSigningFixture(t)

	var gotAgent, gotSigInput string
	path, h := foraserver.NewExchangeServiceHandler(
		&groupExchange{}, foraserver.WithKeyResolver(sig.resolver))
	mux := http.NewServeMux()
	mux.Handle(path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAgent, gotSigInput = r.Header.Get("Signature-Agent"), r.Header.Get("Signature-Input")
		h.ServeHTTP(w, r)
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := foraconnect.NewClient(srv.URL,
		foraconnect.WithSigner(sig.signer), foraconnect.WithSignatureAgent(dir),
		foraconnect.WithRequester(testRequester()))

	// The call must SUCCEED: the header participates in the signature, so a value
	// that reached the wire without being covered correctly would fail here.
	if _, err := client.Discover(context.Background(), &forav1.ResourceQuery{
		Uris: []string{"https://site.test/a"}, Ver: helpers.ProtocolVersion,
	}); err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if want := `sig1="` + dir + `"`; gotAgent != want {
		t.Errorf("Signature-Agent = %q, want %q", gotAgent, want)
	}
	// Present is not enough — an uncovered header is one any intermediary may
	// rewrite, which is the whole reason the component is in the required set.
	if !strings.Contains(gotSigInput, `"signature-agent";key="sig1"`) {
		t.Errorf("Signature-Input = %q; want it to cover its Signature-Agent member", gotSigInput)
	}
}

// The Broker face stamps it too. Both clients reach the wire through the same
// plumbing, and that is the property worth pinning rather than assuming — a
// second construction path is exactly where one knob gets dropped.
func TestWithSignatureAgent_BrokerClientStampsItToo(t *testing.T) {
	const dir = "https://agent.example"
	sig := newSigningFixture(t)

	var gotAgent string
	path, h := foraserver.NewBrokerServiceHandler(
		&stubBroker{}, foraserver.WithKeyResolver(sig.resolver))
	mux := http.NewServeMux()
	mux.Handle(path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAgent = r.Header.Get("Signature-Agent")
		h.ServeHTTP(w, r)
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	broker := foraconnect.NewBrokerClient(srv.URL,
		foraconnect.WithSigner(sig.signer), foraconnect.WithSignatureAgent(dir),
		foraconnect.WithRequester(testRequester()))
	if _, err := broker.Resolve(context.Background(),
		&forav1.DiscoveryRequest{Ver: helpers.ProtocolVersion}); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if want := `sig1="` + dir + `"`; gotAgent != want {
		t.Errorf("Signature-Agent = %q, want %q", gotAgent, want)
	}
}
