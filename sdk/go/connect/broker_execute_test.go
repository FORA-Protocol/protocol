package connect_test

// BrokerClient.Execute and Client.ExecuteBatch, driven through the outermost
// public surface: an SDK-built client over real HTTP to a real Connect
// BrokerService / ExchangeService handler running the SDK's own server verify
// face. The Broker origin is the application service the SDK wraps: it records
// the request it received and answers with a combined response, which is what a
// relaying Broker hands back. What the client owns — building and signing the
// request, the local refusals, decoding the answer — is what these tests assert.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"sync"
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
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// relayBroker records the purchase it received and answers with a canned
// combined response, or with a refusal of its own.
type relayBroker struct {
	forav1connect.UnimplementedBrokerServiceHandler
	answer  *forav1.BrokerTransactionResponse
	refusal error

	mu   sync.Mutex
	got  *forav1.TransactionRequest
	hits atomic.Int64
}

func (b *relayBroker) ExecuteTransaction(
	ctx context.Context, req *connectrpc.Request[forav1.TransactionRequest],
) (*connectrpc.Response[forav1.BrokerTransactionResponse], error) {
	b.hits.Add(1)
	if err := requireVerified(ctx); err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.got = req.Msg
	b.mu.Unlock()
	if b.refusal != nil {
		return nil, b.refusal
	}
	return connectrpc.NewResponse(b.answer), nil
}

func (b *relayBroker) received() *forav1.TransactionRequest {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.got
}

// signedOfferAt mints an offer issued by exchange, priced in currency, signed by
// that Exchange's key, and verifies it as a Verifier that resolved that key would.
func signedOfferAt(t *testing.T, id, exchange, currency string) core.VerifiedOffer {
	t.Helper()
	priv := harness.Key(t, "exchange-key-"+exchange).Private
	offer := sampleOffer(id)
	offer.Exchange = exchange
	offer.Pricing = &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FLAT, Rate: "1.25", Currency: currency}
	sigHex, err := helpers.SignOffer(priv, offer)
	if err != nil {
		t.Fatal(err)
	}
	offer.Signature = sigHex
	offer.SignatureAlgorithm = helpers.OfferSignatureAlgorithm
	keys := helpers.NewStaticKeyResolver(
		map[string]ed25519.PublicKey{exchange: harness.Key(t, "exchange-key-"+exchange).Public},
	)
	return sortOne(t, keys, offer)
}

// A purchase across two Exchanges is one request whose every item carries a
// verifying acceptance, and whose request acceptance verifies as the complete
// in-order projection for EACH Exchange the Broker will relay to. The answer —
// one Exchange refused its whole sub-request, the other sold in two currencies —
// decodes with the refusal on the affected item and the totals kept apart.
func TestBrokerExecute_RelaysAMixedBatchAndDecodesTheCombinedAnswer(t *testing.T) {
	sig := newSigningFixture(t)
	offers := []core.VerifiedOffer{
		signedOfferAt(t, "offer-a1", "exchange-a.test", "USD"),
		signedOfferAt(t, "offer-b1", "exchange-b.test", "USD"),
		signedOfferAt(t, "offer-a2", "exchange-a.test", "EUR"),
	}
	origin := &relayBroker{answer: mixedAnswer(sig)}
	srv := serveBroker(t, sig, origin)

	resp, err := brokerClient(srv, sig).Execute(context.Background(), offers,
		foraconnect.WithIdempotencyKey("relay-key"))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}

	assertSubmitted(t, sig, origin.received(), offers)
	assertCombinedAnswer(t, sig, resp)
}

// mixedAnswer is a Broker's combined answer: one Exchange refused its whole
// sub-request, the other sold in two currencies.
func mixedAnswer(sig signingFixture) *forav1.BrokerTransactionResponse {
	refusal := &forav1.UpstreamRefusal{
		Party: "exchange-b.test",
		Code:  "permission_denied",
		Detail: helpers.TransactionDenialDetail("fora.v1.ExchangeService", "no account",
			forav1.DenialReason_DENIAL_REASON_ACCOUNT_NOT_REGISTERED),
	}
	return &forav1.BrokerTransactionResponse{
		Ver: helpers.ProtocolVersion,
		Items: []*forav1.TransactionResultItem{
			{OfferId: "offer-a1", TransactionId: "tx-a1", Cost: &forav1.Cost{Amount: "1.25", Currency: "USD"}},
			{OfferId: "offer-b1", Refusal: refusal},
			{OfferId: "offer-a2", TransactionId: "tx-a2", Cost: &forav1.Cost{Amount: "1.25", Currency: "EUR"}},
		},
		Exchanges: []*forav1.ExchangeOutcome{
			{Exchange: "exchange-a.test", OfferIds: []string{"offer-a1", "offer-a2"}, AgentIdentityHash: sig.keyID},
			{Exchange: "exchange-b.test", OfferIds: []string{"offer-b1"}},
		},
		Totals: []*forav1.Cost{{Amount: "1.25", Currency: "USD"}, {Amount: "1.25", Currency: "EUR"}},
	}
}

// assertSubmitted checks the one request the Broker received for offers.
func assertSubmitted(
	t *testing.T, sig signingFixture, got *forav1.TransactionRequest, offers []core.VerifiedOffer,
) {
	t.Helper()
	if got.GetVer() != helpers.ProtocolVersion || got.GetIdempotencyKey() != "relay-key" {
		t.Errorf("envelope ver=%q key=%q", got.GetVer(), got.GetIdempotencyKey())
	}
	if !proto.Equal(got.GetRequester(), harness.Requester()) {
		t.Errorf("requester = %+v, want the configured identity", got.GetRequester())
	}
	if len(got.GetItems()) != len(offers) {
		t.Fatalf("items = %d, want %d", len(got.GetItems()), len(offers))
	}
	for i, item := range got.GetItems() {
		if item.GetOffer().GetOfferId() != offers[i].Offer().GetOfferId() {
			t.Errorf("item %d = %q, want request order", i, item.GetOffer().GetOfferId())
		}
		if err := helpers.VerifyOfferAcceptance(item.GetOffer(), got.GetRequester(),
			got.GetIdempotencyKey(), item.GetAgentAcceptance().GetSignature(), sig.pub); err != nil {
			t.Errorf("item %d acceptance does not verify: %v", i, err)
		}
	}
	for _, exchange := range []string{"exchange-a.test", "exchange-b.test"} {
		projected := projectionFor(got, exchange)
		if _, err := helpers.VerifyRequestAcceptanceProjection(
			projected, got.GetAgentRequestAcceptance(), exchange, sig.pub); err != nil {
			t.Errorf("the sub-request for %s would be refused: %v", exchange, err)
		}
	}
}

// assertCombinedAnswer checks that mixedAnswer decoded unchanged.
func assertCombinedAnswer(t *testing.T, sig signingFixture, resp *forav1.BrokerTransactionResponse) {
	t.Helper()
	if r := resp.GetItems()[1].GetRefusal(); r.GetCode() != "permission_denied" ||
		r.GetDetail().GetTransactionDenial().GetReason() != forav1.DenialReason_DENIAL_REASON_ACCOUNT_NOT_REGISTERED {
		t.Errorf("refusal = %+v, want the Exchange's code and typed reason unchanged", r)
	}
	if resp.GetItems()[0].GetTransactionId() != "tx-a1" || resp.GetItems()[2].GetRefusal() != nil {
		t.Errorf("the other Exchange's results must come back unchanged, got %+v", resp.GetItems())
	}
	if len(resp.GetTotals()) != 2 || resp.GetTotals()[0].GetCurrency() != "USD" ||
		resp.GetTotals()[1].GetCurrency() != "EUR" {
		t.Errorf("totals = %+v, want one per currency", resp.GetTotals())
	}
	if len(resp.GetExchanges()) != 2 || resp.GetExchanges()[0].GetAgentIdentityHash() != sig.keyID {
		t.Errorf("exchanges = %+v", resp.GetExchanges())
	}
}

// projectionFor is the sub-request a Broker sends one Exchange: that Exchange's
// items in request order, with the agent's envelope unchanged.
func projectionFor(req *forav1.TransactionRequest, exchange string) *forav1.TransactionRequest {
	sub, _ := proto.Clone(req).(*forav1.TransactionRequest)
	sub.Items = nil
	for _, item := range req.GetItems() {
		if item.GetOffer().GetExchange() == exchange {
			sub.Items = append(sub.Items, item)
		}
	}
	return sub
}

// One offer is the degenerate one-item purchase, built by the same code.
func TestBrokerExecute_SingleOffer(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &relayBroker{answer: &forav1.BrokerTransactionResponse{Ver: helpers.ProtocolVersion}}
	srv := serveBroker(t, sig, origin)

	offer := signedOfferAt(t, "offer-one", "exchange-a.test", "USD")
	if _, err := brokerClient(srv, sig).Execute(context.Background(),
		[]core.VerifiedOffer{offer}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	got := origin.received()
	if len(got.GetItems()) != 1 || got.GetAgentRequestAcceptance() == nil || got.GetIdempotencyKey() == "" {
		t.Errorf("want one signed item, a request acceptance and a minted key, got %+v", got)
	}
}

// The Broker's OWN refusal is an error carrying its typed reason; nothing was bought.
func TestBrokerExecute_BrokerRefusalIsAnError(t *testing.T) {
	sig := newSigningFixture(t)
	refusal := foraserver.AttachDetail(
		connectrpc.NewError(connectrpc.CodeUnauthenticated, errors.New("broker: requester mismatch")),
		helpers.RequestAuthFailureDetail("fora.v1.BrokerService", "requester mismatch",
			forav1.RequestAuthFailureReason_REQUEST_AUTH_FAILURE_REASON_SIGNATURE_INVALID))
	srv := serveBroker(t, sig, &relayBroker{refusal: refusal})

	_, err := brokerClient(srv, sig).Execute(context.Background(),
		[]core.VerifiedOffer{signedOfferAt(t, "offer-a", "exchange-a.test", "USD")})
	detail, ok := foraconnect.ErrorDetailFrom(err)
	if !ok || detail.GetRequestAuthFailure().GetReason() !=
		forav1.RequestAuthFailureReason_REQUEST_AUTH_FAILURE_REASON_SIGNATURE_INVALID {
		t.Fatalf("error = %v, want the Broker's request_auth_failure", err)
	}
}

// ExecuteBatch buys several offers from one Exchange in one request. A set that
// spans Exchanges is refused before sending: purchase-refusal-vectors.json records
// that refusal with the other local ones.
func TestExecuteBatch_BuysSeveralOffersFromOneExchange(t *testing.T) {
	sig := newSigningFixture(t)
	origin := &recordingExecute{}
	srv := serveExchange(t, sig, origin)
	client := sig.agentClient(srv)

	same := []core.VerifiedOffer{
		signedOfferAt(t, "offer-1", vectorio.ExchangeHost, "USD"),
		signedOfferAt(t, "offer-2", vectorio.ExchangeHost, "USD"),
	}
	if _, err := client.ExecuteBatch(context.Background(), same); err != nil {
		t.Fatalf("ExecuteBatch: %v", err)
	}
	if n := len(origin.req.GetItems()); n != 2 {
		t.Fatalf("items = %d, want 2", n)
	}
	if _, err := helpers.VerifyRequestAcceptanceProjection(
		origin.req, origin.req.GetAgentRequestAcceptance(), vectorio.ExchangeHost, sig.pub); err != nil {
		t.Errorf("request acceptance does not verify: %v", err)
	}
}

// brokerSignatureAgentRefusal drives a Broker purchase whose client signs as
// signatureAgent, records the refusal under name, and fails the test if the Broker
// was contacted: every Signature-Agent refusal is local.
func brokerSignatureAgentRefusal(t *testing.T, name, signatureAgent string) (purchaseRefusalVector, error) {
	t.Helper()
	sig := newSigningFixture(t)
	broker := &relayBroker{answer: &forav1.BrokerTransactionResponse{}}
	c := purchaseRefusalCase{
		name, "broker_execute",
		&purchaseRequester{ID: harness.AgentRequesterID, Domain: harness.AgentHost}, true, signatureAgent,
		[]*purchaseOffer{{OfferID: "offer-a", Exchange: "exchange-a.test"}},
	}
	_, err := foraconnect.NewBrokerClient(serveBroker(t, sig, broker).URL, purchaseClientOptions(sig, c)...).
		Execute(context.Background(), purchaseVerifiedOffers(t, c.offers))
	if broker.hits.Load() != 0 {
		t.Fatalf("%s: the Broker was contacted; the refusal must be local", name)
	}
	return purchaseRefusalOf(t, c, err), err
}

// The Broker purchase check reads the Signature-Agent with the reader the signer
// uses, so an https origin followed by a path other than the key directory's is
// refused before sending with the token that reader's error names. Go alone reads
// the -01 key-directory URL form, so this row is not in the shared corpus: the
// Python and TypeScript signers refuse any path as signature_agent_not_origin.
func TestBrokerExecute_RefusesASignatureAgentThatIsNotAKeyDirectory(t *testing.T) {
	v, err := brokerSignatureAgentRefusal(t, "broker_execute_signature_agent_not_key_directory",
		"https://"+harness.AgentHost+"/")

	if v.Outcome != "refused:signature_agent_not_key_directory" {
		t.Errorf("outcome = %q, want refused:signature_agent_not_key_directory", v.Outcome)
	}
	if !errors.Is(err, helpers.ErrSignatureAgentNotKeyDirectory) {
		t.Errorf("error = %v, want it to match helpers.ErrSignatureAgentNotKeyDirectory", err)
	}
}

// A Signature-Agent can carry a credential, and the refusal names the value, so
// the reader redacts its userinfo: no message in the error chain carries it.
func TestBrokerExecute_RefusesASignatureAgentWithCredentialsWithoutNamingThem(t *testing.T) {
	for _, scheme := range []string{"https", "http"} {
		t.Run(scheme, func(t *testing.T) {
			v, err := brokerSignatureAgentRefusal(t, "broker_execute_signature_agent_credentials",
				scheme+"://user:pw@"+harness.AgentHost)

			if v.Outcome != "refused:signature_agent_not_origin" {
				t.Errorf("outcome = %q, want refused:signature_agent_not_origin", v.Outcome)
			}
			if strings.Contains(err.Error(), "pw") {
				t.Errorf("error = %q, names the credential", err)
			}
		})
	}
}
