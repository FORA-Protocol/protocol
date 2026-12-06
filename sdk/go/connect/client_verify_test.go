package connect_test

// Integration suite for the sdk/go L2 low-tier CLIENT face (connect.Client +
// core.Verifier + the fail-closed {verified, rejected} contract + the VerifiedOffer
// compile guard + WithVerification opt-out). The Client and its options live in
// sdk/go/connect, the Verifier / Result / VerifiedOffer / Mode in sdk/go/core, and
// the server handler the closed round-trip verifies against in sdk/go/connectserver.
//
// TESTING DOCTRINE: these tests drive behavior through the OUTERMOST public
// surface — a real Connect ExchangeService client built by the SDK, talking over
// real HTTP (the peer network) to a real Connect handler that runs the SDK's
// server verify face — and assert back through that same surface. The transport
// is never mocked. The only injected app dependencies are the L1 Signer, the L1
// KeyResolver, and (server-side) an in-memory ReplayStore test-double: those are
// application-supplied holders the SDK orchestrates over, not mocks of the code
// under test.

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"google.golang.org/protobuf/proto"
)

// ---------------------------------------------------------------------------
// Factories (no inline test-data construction in the test bodies).
// ---------------------------------------------------------------------------

// discoverServed is the client agentClient builds with opts for a verifying server
// that answers offers, and what its discover returns; it fails the test when the
// discover fails.
func (f signingFixture) discoverServed(
	t *testing.T, offers []*forav1.Offer, opts ...foraconnect.ClientOption,
) (*foraconnect.Client, core.DiscoveryResult) {
	t.Helper()
	client := f.agentClient(newVerifyingServer(t, f, newMemReplayStore(), offers), opts...)
	return client, discoverAll(t, client)
}

// signedMeteredOffer is sampleOffer priced PER_UNIT per token with the given
// estimate (nil leaves it unset), genuinely signed with priv.
func signedMeteredOffer(t *testing.T, priv ed25519.PrivateKey, id string, estimate *int32) *forav1.Offer {
	t.Helper()
	o := sampleOffer(id)
	o.Pricing = &forav1.Pricing{
		Model: forav1.PricingModel_PRICING_MODEL_PER_UNIT, Rate: "0.00002", Currency: "USD",
		Unit: proto.String("tokens"), EstimatedQuantity: estimate,
	}
	return signOffer(t, priv, o)
}

// ---------------------------------------------------------------------------
// 1. Client sign round-trips through the verifier (guards the RoundTripper decision).
// ---------------------------------------------------------------------------

// TestClientSign_RoundTripsThroughServerVerify pins that a request signed by the
// L2 client sign face verifies byte-identically through the SDK server verify
// face (helpers.VerifyRequestResolved under the hood). This is the #1 interop
// guard: sign MUST be realized as a signing http.RoundTripper (Content-Digest
// over marshaled body bytes), NOT a connect.Interceptor. A client built with the
// injected Signer and pointed at the verifying server is ACCEPTED.
//
// Round-trip: client sign(RoundTripper) → real HTTP → server verify face →
// origin handler → response back through the same client. Full protocol
// round-trip, every leg.
func TestClientSign_RoundTripsThroughServerVerify(t *testing.T) {
	t.Parallel()
	// Execute needs a VerifiedOffer; but this test only asserts transport
	// acceptance, so a discover round-trip (empty offer set) is the minimal
	// signed call. It must be accepted (no Unauthenticated).
	newSigningFixture(t).discoverServed(t, nil)
}

// TestClientSign_NakedClientRejected pins the negative path: a client with NO
// signer (naked http, unsigned request) is rejected by the server verify face
// with connect.CodeUnauthenticated — and the origin handler never runs.
func TestClientSign_NakedClientRejected(t *testing.T) {
	t.Parallel()
	sig := newSigningFixture(t)
	srv := newVerifyingServer(t, sig, newMemReplayStore(), nil)

	// A naked Connect client built directly over the generated stub — no SDK sign
	// face, so the request carries no RFC 9421 signature.
	naked := forav1connect.NewExchangeServiceClient(harness.OwnClient(t, srv.Target), srv.URL)
	_, err := naked.DiscoverResources(context.Background(), connectrpc.NewRequest(stack.ValidQuery()))
	if err == nil {
		t.Fatal("unsigned request must be rejected by the verify face")
	}
	if got := connectrpc.CodeOf(err); got != connectrpc.CodeUnauthenticated {
		t.Fatalf("unsigned request: want CodeUnauthenticated, got %v (err=%v)", got, err)
	}
}

// ---------------------------------------------------------------------------
// 2. Fail-closed {verified, rejected}: Discover sorts offers by authenticity.
// ---------------------------------------------------------------------------

// TestDiscover_SortsVerifiedAndRejected pins the fail-closed contract: Discover
// verifies EVERY returned offer against the exchange's offer-signing key (resolved
// through the injected KeyResolver), landing a genuinely-signed offer in Verified
// and a wrong-key offer in Rejected — with a reason. Neither is silently dropped.
func TestDiscover_SortsVerifiedAndRejected(t *testing.T) {
	t.Parallel()
	sig := newSigningFixture(t)
	off := newOfferFixture(t)
	// The client holds the exchange's offer-verifying key.
	_, res := sig.discoverServed(
		t,
		[]*forav1.Offer{off.good, off.doctored},
		foraconnect.WithOfferKey(vectorio.ExchangeHost, off.exchangePub),
	)
	if len(res.Verified()) != 1 {
		t.Fatalf("want exactly 1 verified offer, got %d", len(res.Verified()))
	}
	if got := res.Verified()[0].Offer().GetOfferId(); got != "offer-good" {
		t.Fatalf("verified offer id: want offer-good, got %q", got)
	}
	if len(res.Rejected()) != 1 {
		t.Fatalf("want exactly 1 rejected offer, got %d", len(res.Rejected()))
	}
	if got := res.Rejected()[0].Offer.GetOfferId(); got != "offer-doctored" {
		t.Fatalf("rejected offer id: want offer-doctored, got %q", got)
	}
	if res.Rejected()[0].Reason == nil {
		t.Fatal("rejected offer must carry a non-nil reason")
	}
	if !errors.Is(res.Rejected()[0].Reason, helpers.ErrOfferSignatureInvalid) {
		t.Fatalf("rejected reason: want ErrOfferSignatureInvalid, got %v", res.Rejected()[0].Reason)
	}
}

// TestDiscover_MeteredOfferEstimateOptionalButPositive pins how the Verifier
// treats a metered offer's estimate, for offers the Exchange genuinely signed
// and that have not expired. An offer with an estimate verifies, and so does
// one without: the estimate is optional, and without it the purchase charges
// one unit at the rate (1 × R) instead of the estimate times the rate (E × R).
// Either charge is final, and a usage report afterwards is only a record. An
// offer that states a zero estimate lands in Rejected, since a stated estimate
// is positive. The proto rules refuse the zero estimate too, so a client refuses a
// whole answer that carries it (TestClient_RefusesAnInvalidAnswer's rule) before its
// Verifier sorts anything; the Verifier is therefore driven directly, as the core
// package exposes it.
func TestDiscover_MeteredOfferEstimateOptionalButPositive(t *testing.T) {
	t.Parallel()
	exPriv, exPub := harness.Key(t, "exchange-metered-offers").Pair()
	res := verifierOf(vectorio.ExchangeHost, exPub).Sort(context.Background(), []*forav1.Offer{
		signedMeteredOffer(t, exPriv, "offer-estimated", proto.Int32(2500)),
		signedMeteredOffer(t, exPriv, "offer-unestimated", nil),
		signedMeteredOffer(t, exPriv, "offer-zero-estimate", proto.Int32(0)),
	})
	verified := map[string]bool{}
	for _, v := range res.Verified {
		verified[v.Offer().GetOfferId()] = true
	}
	if len(verified) != 2 || !verified["offer-estimated"] || !verified["offer-unestimated"] {
		t.Fatalf("want offer-estimated and offer-unestimated verified, got %v", verified)
	}
	if len(res.Rejected) != 1 || res.Rejected[0].Offer.GetOfferId() != "offer-zero-estimate" {
		t.Fatalf("want only offer-zero-estimate rejected, got %d rejected", len(res.Rejected))
	}
	if !errors.Is(res.Rejected[0].Reason, helpers.ErrMeteredEstimateNotPositive) {
		t.Fatalf("rejected reason: want ErrMeteredEstimateNotPositive, got %v", res.Rejected[0].Reason)
	}
}

// verifierOf is a Verifier that knows the offer-signing key of one Exchange.
func verifierOf(exchange string, pub ed25519.PublicKey) core.Verifier {
	return core.NewVerifier(helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{exchange: pub}), harness.Wall)
}

// TestDiscover_RejectsOfferWhoseTermCarriesPricing pins that an offer whose term
// carries a second copy of the price lands in Rejected even though the Exchange
// genuinely signed it and it has not expired: an offer states its price once, in
// Offer.pricing. The same offer with an unpriced term verifies. SignOffer refuses
// a priced term, so that offer is signed over its canonical bytes directly. The proto
// rules refuse the priced term too, so the Verifier is driven directly, as in
// TestDiscover_MeteredOfferEstimateOptionalButPositive.
func TestDiscover_RejectsOfferWhoseTermCarriesPricing(t *testing.T) {
	t.Parallel()
	exPriv, exPub := harness.Key(t, "exchange-priced-term").Pair()
	unpriced := sampleOffer("offer-unpriced-term")
	unpriced.Terms = []*forav1.LicenseTerm{{Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED}}
	unpriced = signOffer(t, exPriv, unpriced)

	priced := sampleOffer("offer-priced-term")
	priced.Terms = []*forav1.LicenseTerm{{
		Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
		Pricing:   proto.Clone(priced.Pricing).(*forav1.Pricing),
	}}
	if _, err := helpers.SignOffer(exPriv, priced); !errors.Is(err, helpers.ErrOfferTermPriced) {
		t.Fatalf("SignOffer of a priced term: want ErrOfferTermPriced, got %v", err)
	}
	payload, err := helpers.CanonicalOfferBytes(priced)
	if err != nil {
		t.Fatalf("canonical priced: %v", err)
	}
	priced.Signature = hex.EncodeToString(ed25519.Sign(exPriv, payload))
	priced.SignatureAlgorithm = helpers.OfferSignatureAlgorithm

	res := verifierOf(vectorio.ExchangeHost, exPub).Sort(context.Background(), []*forav1.Offer{unpriced, priced})
	if len(res.Verified) != 1 || res.Verified[0].Offer().GetOfferId() != "offer-unpriced-term" {
		t.Fatalf("want only offer-unpriced-term verified, got %d verified", len(res.Verified))
	}
	if len(res.Rejected) != 1 || res.Rejected[0].Offer.GetOfferId() != "offer-priced-term" {
		t.Fatalf("want only offer-priced-term rejected, got %d rejected", len(res.Rejected))
	}
	if !errors.Is(res.Rejected[0].Reason, helpers.ErrOfferTermPriced) {
		t.Fatalf("rejected reason: want ErrOfferTermPriced, got %v", res.Rejected[0].Reason)
	}
}

// TestExecute_AcceptsVerifiedOffer pins that Execute succeeds on a genuinely
// verified offer produced by Discover — the positive half of the compile guard,
// exercised at runtime through the full client→server→origin round-trip.
func TestExecute_AcceptsVerifiedOffer(t *testing.T) {
	t.Parallel()
	sig := newSigningFixture(t)
	off := newOfferFixture(t)
	client, res := sig.discoverServed(
		t,
		[]*forav1.Offer{off.good},
		foraconnect.WithOfferKey(vectorio.ExchangeHost, off.exchangePub),
	)
	if len(res.Verified()) != 1 {
		t.Fatalf("want 1 verified offer, got %d", len(res.Verified()))
	}
	// Execute takes ONLY a VerifiedOffer — this compiles because res.Verified()[0]
	// is one. Passing res.Rejected()[0] (a RejectedOffer) or a raw *forav1.Offer
	// here would NOT compile; TestExecuteAcceptsOnlyAVerifiedOffer builds those cases.
	if _, err := client.Execute(context.Background(), res.Verified()[0]); err != nil {
		t.Fatalf("Execute on a verified offer must succeed, got: %v", err)
	}
}

// TestExecute_StampsProtocolVersion pins the send-side half of the ver contract
// ("Protocol version" in fora.proto): a sender MUST stamp ver, from the single
// constant. Execute builds the whole TransactionRequest, so the SDK is the sender
// and owns the field — before this it shipped ver "" on every transaction.
//
// This asserts an OMISSION cannot return. The sdk/go SSOT guard scans source for a
// bare `Ver: "…"` literal, which catches the wrong VALUE but is blind to a missing
// field; only observing the request at the origin can catch that.
func TestExecute_StampsProtocolVersion(t *testing.T) {
	t.Parallel()
	sig := newSigningFixture(t)
	off := newOfferFixture(t)
	srv, origin := newVerifyingServerStub(t, sig, newMemReplayStore(), []*forav1.Offer{off.good})

	client := sig.agentClient(srv, foraconnect.WithOfferKey(vectorio.ExchangeHost, off.exchangePub))

	// Discover sends the caller's query unmodified, so this test is the sender for
	// the discovery leg and stamps ver from the constant, as the contract requires.
	query := stack.ValidQuery()
	query.Ver = helpers.ProtocolVersion
	res, err := client.Discover(context.Background(), query)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(res.Verified()) != 1 {
		t.Fatalf("want 1 verified offer, got %d", len(res.Verified()))
	}
	if _, err := client.Execute(context.Background(), res.Verified()[0]); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	sent := origin.lastExecute()
	if sent == nil {
		t.Fatal("origin observed no TransactionRequest — the capture is wired wrong, so this test would pass vacuously")
	}
	if got := sent.GetVer(); got != helpers.ProtocolVersion {
		t.Errorf("TransactionRequest.ver = %q, want %q — Execute must stamp the version from helpers.ProtocolVersion",
			got, helpers.ProtocolVersion)
	}
}

// ---------------------------------------------------------------------------
// 4. Every offer is verified: nothing turns verification off.
// ---------------------------------------------------------------------------

// TestVerification_RejectsUnverifiable pins that verification lands an offer with no
// resolvable exchange key in Rejected — it is never silently promoted to Verified,
// and no option makes it so.
func TestVerification_RejectsUnverifiable(t *testing.T) {
	t.Parallel()
	sig := newSigningFixture(t)
	off := newOfferFixture(t)
	// No WithOfferKey → the client cannot resolve the exchange offer key, so even
	// the genuinely-signed offer is UNVERIFIABLE and must be rejected.
	_, res := sig.discoverServed(t, []*forav1.Offer{off.good})
	if len(res.Verified()) != 0 {
		t.Fatalf("no resolvable offer key must verify nothing, got %d verified", len(res.Verified()))
	}
	if len(res.Rejected()) != 1 {
		t.Fatalf("the unverifiable offer must be rejected, got %d rejected", len(res.Rejected()))
	}
}

// TestWithOfferKey_VerifiesItsOwnExchangeOnly pins that WithOfferKey holds one
// Exchange's key and answers for no other: an offer naming another Exchange has no key,
// however genuine its signature is under the key the option holds.
func TestWithOfferKey_VerifiesItsOwnExchangeOnly(t *testing.T) {
	t.Parallel()
	sig := newSigningFixture(t)
	off := newOfferFixture(t)
	_, res := sig.discoverServed(t, []*forav1.Offer{off.good},
		foraconnect.WithOfferKey("another-exchange.test", off.exchangePub))
	if len(res.Verified()) != 0 || len(res.Rejected()) != 1 {
		t.Fatalf("an offer of %s under a key held for another-exchange.test: %d verified, %d rejected; want 0 and 1",
			vectorio.ExchangeHost, len(res.Verified()), len(res.Rejected()))
	}
	if !errors.Is(res.Rejected()[0].Reason, helpers.ErrUnknownKey) {
		t.Fatalf("rejected reason: want ErrUnknownKey, got %v", res.Rejected()[0].Reason)
	}
}
