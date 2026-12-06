package connect_test

// Client-request golden-vector emitter: where each verb sends, and what it stamps.
//
// "The same verbs, with the same names" is the whole claim the three clients make to each
// other, and two things have to be identical for it to hold. The ADDRESS — a Connect
// unary path is `/<fully-qualified service>/<method>`, so a verb that picks a different
// method name reaches a different RPC, or none. And the ENVELOPE — `ver` and the
// idempotency key are stamped fill-when-empty, because the key identifies the ACTION
// rather than the attempt and a caller who mints their own for their own dedup must not
// have it discarded, or every retry of theirs is counted as a second purchase.
//
// Neither is visible from the type signatures the parity map compares. A client can
// export `reportUsage` and send it to the wrong method, or overwrite a caller's key, and
// nothing about the exported surface says so.
//
// What is NOT pinned is the body's bytes. Go reaches the wire through protojson while the
// two JSON clients build the object directly, so the same message legitimately serializes
// differently — an emit-unpopulated rendering carries zero-valued fields the others omit.
// The corpus therefore records the envelope PROJECTION, which is the part that is a
// decision rather than an encoding.
//
// Vectors are captured by driving the REAL client against a server that records what
// arrived, so this records what the oracle does rather than a description of it.
//
// The offer-derived verbs reach the recorder through the client's guarded leg, so this
// emitter is a peer test: its drift check runs in the peer suite (scripts/peer-suites.sh
// go), and so does its replay, client_request_corpus_peer_test.go. Its test sits alone in
// gen_client_request_corpus_peer_test.go, so the builders here declare no test and the
// replay may share them.
//
// It only compares; a mismatch leaves a .got file beside the corpus (vectorio.Check). TEST
// INFRASTRUCTURE.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraconnect "github.com/FORA-Protocol/protocol/sdk/go/connect"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

const clientRequestVectorsPath = "testdata/client-request-vectors.json"

// publisherURI is the one URI the discovery verbs of this corpus ask about.
const publisherURI = "https://publisher.test/a"

// clientRequestVector is one verb's destination and stamped envelope.
type clientRequestVector struct {
	Name string `json:"name"`
	// The verb, spelled as the API-surface design names it. The three clients spell it
	// in their own casing (reportUsage / report_usage / ReportUsage); this is the one
	// name they all mean.
	Verb string `json:"verb"`
	// The Connect unary path the call is sent to, which every client must reproduce.
	Path string `json:"path"`
	// The protocol version the client stamped.
	Ver string `json:"ver"`
	// The idempotency key on the wire when it was the CALLER's or PINNED. Empty means
	// the client minted one, whose value is fresh per call and so cannot be recorded —
	// `key_minted` says which of the two happened.
	IdempotencyKey string `json:"idempotency_key"`
	// Whether the client minted a key rather than carrying one it was given.
	KeyMinted bool `json:"key_minted"`
	// The requester the client forwarded, empty when the verb carries none.
	RequesterID string `json:"requester_id"`
	// Outcome is always "accepted": the operation refuses no row of this list.
	Outcome string `json:"outcome"`
}

// recordingOrigin is a peer that answers every FORA method with an empty message and
// records the path and body it is given (sentRequest). It is a bare answer rather than a
// generated handler because what is under test is what the CLIENT sent, and a generated
// handler would parse the body away before this could read it.
//
// The offer-derived verbs reach it through the client's guarded leg, which dials only an
// address the SSRF guard passes; the client trusts it through WithRootCAs, on its home leg
// too.
func recordingOrigin(t *testing.T) *harness.Peer {
	t.Helper()
	origin := harness.NewPeer(t)
	origin.Answer(harness.Bytes(nil).WithHeader("Content-Type", helpers.ContentTypeProto))
	// The one answer that is not empty: a discovery answer names its Exchange, and the
	// client refuses one that does not, as it refuses any answer that breaks the proto rules.
	discovered, err := proto.Marshal(&forav1.ResourceResponse{Exchange: vectorio.ExchangeHost})
	if err != nil {
		t.Fatal(err)
	}
	origin.Route(forav1connect.ExchangeServiceDiscoverResourcesProcedure,
		harness.Bytes(discovered).WithHeader("Content-Type", helpers.ContentTypeProto))
	return origin
}

// sentRequest fails the test unless origin received exactly one request, and returns its
// path and its binary protobuf body decoded as the message the method takes and rendered
// as the proto-JSON object the contract names (snake_case members).
func sentRequest(t *testing.T, origin *harness.Peer) (string, map[string]any) {
	t.Helper()
	r := origin.Only(t)
	method, err := methodAt(r.Path)
	if err != nil {
		t.Fatalf("the request went to %s: %v", r.Path, err)
	}
	msg := dynamicpb.NewMessage(method.Input())
	if err := proto.Unmarshal(r.Body, msg); err != nil {
		t.Fatalf("the request to %s carries no %s: %v", r.Path, method.Input().FullName(), err)
	}
	raw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(msg)
	if err != nil {
		t.Fatalf("render the request to %s: %v", r.Path, err)
	}
	body := map[string]any{}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("the request to %s renders no JSON object (%v): %s", r.Path, err, raw)
	}
	return r.Path, body
}

// methodAt is the method a Connect unary path, /<service>/<method>, names.
func methodAt(path string) (protoreflect.MethodDescriptor, error) {
	service, method, ok := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if !ok {
		return nil, fmt.Errorf("%q is not /<service>/<method>", path)
	}
	desc, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(service))
	if err != nil {
		return nil, err
	}
	svc, ok := desc.(protoreflect.ServiceDescriptor)
	if !ok {
		return nil, fmt.Errorf("%s is not a service", service)
	}
	if m := svc.Methods().ByName(protoreflect.Name(method)); m != nil {
		return m, nil
	}
	return nil, fmt.Errorf("%s has no method %s", service, method)
}

func buildClientRequestVectors(t *testing.T) []clientRequestVector {
	t.Helper()
	requester := harness.Requester()
	// The offer-derived leg dials a recorder here. That leg exists precisely because the
	// address comes off a signed message rather than configuration, and its rule has its
	// own corpus next door; what this one records is the path and the envelope, so the
	// endpoint is fixed at the recorder.
	baseOpts := []foraconnect.ClientOption{
		foraconnect.WithRequester(requester),
		// Register reads an Exchange's published requirements before it signs. What
		// this corpus records is the path and the envelope, so the read is stubbed
		// out to an Exchange that publishes neither a terms digest nor a schema —
		// the ordinary pass-through case, and the one that leaves the recorded body
		// to the caller's own fields. Inert for every other verb.
		foraconnect.WithRegistrationRequirements(publishesNothing{}),
	}

	var out []clientRequestVector
	// The exchange domain a report names must be the host its endpoint is on — the
	// same-host rule is what stops an offer redirecting a signed call — so the recorder's
	// own host is what the offer-derived verbs address. It names the run's peer and its
	// port, which is why none of the recorded fields is the exchange.
	capture := func(name, verb string, run func(client *foraconnect.Client, exchange string) error) {
		t.Helper()
		srv := recordingOrigin(t)
		opts := append(append([]foraconnect.ClientOption{}, baseOpts...),
			foraconnect.WithRootCAs(srv.Trust), foraconnect.WithEndpointResolver(foraconnect.FixedEndpoint{Endpoint: srv.URL}))
		if err := run(foraconnect.NewClient(srv.URL, opts...), srv.Host); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		path, body := sentRequest(t, srv)
		key, _ := body["idempotency_key"].(string)
		ver, _ := body["ver"].(string)
		out = append(out, clientRequestVector{
			Outcome: vectorio.Accepted,
			Name:    name, Verb: verb, Path: path, Ver: ver,
			IdempotencyKey: pinnedOrMinted(key),
			KeyMinted:      key != "" && pinnedOrMinted(key) == "",
			RequesterID:    requesterIDOf(body),
		})
	}

	capture("discover", "discover", func(c *foraconnect.Client, exchange string) error {
		_, err := c.Discover(context.Background(), &forav1.ResourceQuery{Exchange: exchange, Uris: []string{publisherURI}})
		return err
	})
	capture("discover_caller_ver_wins", "discover", func(c *foraconnect.Client, exchange string) error {
		_, err := c.Discover(context.Background(),
			&forav1.ResourceQuery{Exchange: exchange, Uris: []string{publisherURI}, Ver: "9.9"})
		return err
	})
	capture("report_usage_key_minted", "reportUsage", func(c *foraconnect.Client, exchange string) error {
		_, err := c.ReportUsage(context.Background(),
			&forav1.UsageReport{Exchange: exchange, TransactionId: "t-1"})
		return err
	})
	capture("report_usage_caller_key_wins", "reportUsage", func(c *foraconnect.Client, exchange string) error {
		_, err := c.ReportUsage(context.Background(), &forav1.UsageReport{
			Exchange: exchange, TransactionId: "t-1", IdempotencyKey: pinnedKey,
		})
		return err
	})
	capture("dispute_key_pinned", "dispute", func(c *foraconnect.Client, exchange string) error {
		_, err := c.Dispute(context.Background(), &forav1.DisputeRequest{
			Exchange:      exchange,
			TransactionId: "t-1",
			ReportId:      "r-1",
			Reason:        forav1.DisputeReason_DISPUTE_REASON_DELIVERY_FAILED,
		}, foraconnect.WithIdempotencyKey(pinnedKey))
		return err
	})
	capture("register", "register", func(c *foraconnect.Client, exchange string) error {
		_, err := c.Register(context.Background(), &forav1.RegisterRequest{Exchange: exchange})
		return err
	})
	capture("register_caller_ver_wins", "register", func(c *foraconnect.Client, exchange string) error {
		_, err := c.Register(context.Background(),
			&forav1.RegisterRequest{Exchange: exchange, Ver: "9.9"})
		return err
	})
	capture("get_account_status", "getAccountStatus", func(c *foraconnect.Client, exchange string) error {
		_, err := c.GetAccountStatus(context.Background(),
			&forav1.GetAccountStatusRequest{Exchange: exchange})
		return err
	})
	out = append(out, executeVector(t, baseOpts))
	out = append(out, brokerResolveVector(t, baseOpts))
	out = append(out, brokerExecuteVector(t, baseOpts))
	out = append(out, catalogVectors(t, baseOpts)...)
	return out
}

// catalogVectors captures the publisher's three verbs, which live on their own
// client because CatalogService is its own address — an Exchange advertises it
// separately from the ExchangeService endpoint — and its caller is a different
// party with a different key. They carry no idempotency key by design (the catalog
// upsert and delete are naturally idempotent, so a key there would be ceremony)
// and forward no requester (the caller is the request's signer), so both columns
// record empty: a client that minted a key or stamped the requester it was built
// with would move them.
func catalogVectors(t *testing.T, baseOpts []foraconnect.ClientOption) []clientRequestVector {
	t.Helper()
	var out []clientRequestVector
	capture := func(name, verb string, run func(c *foraconnect.CatalogClient, exchange string) error) {
		t.Helper()
		srv := recordingOrigin(t)
		opts := append(append([]foraconnect.ClientOption{}, baseOpts...), foraconnect.WithRootCAs(srv.Trust))
		if err := run(foraconnect.NewCatalogClient(srv.URL, opts...), srv.Host); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		path, body := sentRequest(t, srv)
		ver, _ := body["ver"].(string)
		key, _ := body["idempotency_key"].(string)
		out = append(out, clientRequestVector{
			Outcome: vectorio.Accepted,
			Name:    name, Verb: verb, Path: path, Ver: ver,
			IdempotencyKey: key, KeyMinted: false, RequesterID: requesterIDOf(body),
		})
	}
	entry := &forav1.ResourceEntry{Domain: "publisher.test", Path: "/x", Terms: []*forav1.LicenseTerm{{
		Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
		Pricing:   &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FREE, Rate: "0"},
	}}}
	capture("push_resources", "pushResources", func(c *foraconnect.CatalogClient, exchange string) error {
		_, err := c.PushResources(context.Background(), &forav1.PushResourcesRequest{
			Exchange: exchange, TenantId: "tenant-1",
			Entries: []*forav1.ResourceEntry{entry},
		})
		return err
	})
	// `ver` is filled only when the caller left it empty, on the catalog legs as on
	// every other. Discovery had a case for that rule and the catalog verbs did not,
	// so a port that stamped unconditionally — overwriting a version its caller chose
	// deliberately — stayed green here while Go's own tests caught it.
	capture(
		"push_resources_caller_ver_wins",
		"pushResources",
		func(c *foraconnect.CatalogClient, exchange string) error {
			_, err := c.PushResources(context.Background(), &forav1.PushResourcesRequest{
				Exchange: exchange, TenantId: "tenant-1", Ver: "9.9",
				Entries: []*forav1.ResourceEntry{entry},
			})
			return err
		},
	)
	capture("remove_resources", "removeResources", func(c *foraconnect.CatalogClient, exchange string) error {
		_, err := c.RemoveResources(context.Background(), &forav1.RemoveResourcesRequest{
			Exchange: exchange, TenantId: "tenant-1",
			Resources: []*forav1.ResourceRef{{Domain: "publisher.test", Path: "/x"}},
		})
		return err
	})
	capture("refresh_catalog", "refreshCatalog", func(c *foraconnect.CatalogClient, exchange string) error {
		_, err := c.RefreshCatalog(context.Background(), &forav1.RefreshCatalogRequest{
			Exchange: exchange, TenantId: "tenant-1",
		})
		return err
	})
	return out
}

// executeVector captures the purchase, which is the verb with the most envelope of all:
// it BUILDS the whole request rather than stamping a caller's, so `ver`, the key and the
// requester are all the client's own. It is captured separately because it needs a
// verified offer and a signer, which the discovery verbs do not.
//
// `fetch` has no vector here and no envelope to record: it is a GET against an
// already-issued URL, so nothing on that path mutates state and there is no key to pin.
// What it does carry is pinned by content-fetch-vectors.json.
func executeVector(t *testing.T, baseOpts []foraconnect.ClientOption) clientRequestVector {
	t.Helper()
	p := newPurchaseCapture(t)

	client := foraconnect.NewClient(p.srv.URL, p.clientOptions(baseOpts,
		foraconnect.WithOfferKey(vectorio.ExchangeHost, p.offers.exchangePub))...)
	verified := verifyStrict(t, p.offers.good, p.offers.exchangePub)
	if _, err := client.Execute(context.Background(), verified,
		foraconnect.WithIdempotencyKey(pinnedKey)); err != nil {
		t.Fatalf("execute: %v", err)
	}
	return p.vector(t, "execute_key_pinned", "execute")
}

// pinnedKey is the one idempotency key the corpus records verbatim. A minted key is fresh
// per call, so recording its value would make the corpus non-deterministic; what matters
// about a minted key is that it exists and is not the caller's.
const pinnedKey = "idem-pinned-1"

func pinnedOrMinted(key string) string {
	if key == pinnedKey {
		return key
	}
	return ""
}

func requesterIDOf(body map[string]any) string {
	requester, ok := body["requester"].(map[string]any)
	if !ok {
		return ""
	}
	id, _ := requester["id"].(string)
	return id
}

// brokerResolveVector captures the Broker's verb, which lives on its own client because a
// Broker is not an Exchange: it fans a query out across the Exchanges it knows, so its
// address is the Broker's and not any Exchange's.
func brokerResolveVector(t *testing.T, opts []foraconnect.ClientOption) clientRequestVector {
	t.Helper()
	srv := recordingOrigin(t)
	if _, err := foraconnect.NewBrokerClient(srv.URL, append(opts, foraconnect.WithRootCAs(srv.Trust))...).
		Resolve(context.Background(), &forav1.DiscoveryRequest{Uris: []string{publisherURI}}); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	path, body := sentRequest(t, srv)
	ver, _ := body["ver"].(string)
	return clientRequestVector{
		Outcome: vectorio.Accepted,
		Name:    "resolve", Verb: "resolve", Path: path, Ver: ver,
		RequesterID: requesterIDOf(body),
	}
}

// brokerExecuteVector captures the relayed purchase. Like execute it BUILDS the whole
// request, so `ver`, the key and the requester are all the client's own; unlike execute it
// goes to the Broker's address and the BrokerService method of the same name. The client
// signs as the directory the requester's domain names, which a Broker requires and the
// client checks before sending.
func brokerExecuteVector(t *testing.T, baseOpts []foraconnect.ClientOption) clientRequestVector {
	t.Helper()
	p := newPurchaseCapture(t)

	client := foraconnect.NewBrokerClient(p.srv.URL, p.clientOptions(baseOpts)...)
	verified := verifyStrict(t, p.offers.good, p.offers.exchangePub)
	if _, err := client.Execute(context.Background(), []core.VerifiedOffer{verified},
		foraconnect.WithIdempotencyKey(pinnedKey)); err != nil {
		t.Fatalf("broker execute: %v", err)
	}
	return p.vector(t, "broker_execute_key_pinned", "brokerExecute")
}

// purchaseCapture is what both purchase vectors start from: a signer, an offer the
// Exchange signed, and an origin that records the request it is sent.
type purchaseCapture struct {
	sig    signingFixture
	offers offerFixture
	srv    *harness.Peer
}

func newPurchaseCapture(t *testing.T) *purchaseCapture {
	t.Helper()
	p := &purchaseCapture{sig: newSigningFixture(t), offers: newOfferFixture(t)}
	p.srv = recordingOrigin(t)
	return p
}

// clientOptions are base, then the options of a client that trusts the origin and acts as
// the test agent with the fixture's key, then extra.
func (p *purchaseCapture) clientOptions(
	base []foraconnect.ClientOption, extra ...foraconnect.ClientOption,
) []foraconnect.ClientOption {
	opts := append(append([]foraconnect.ClientOption{}, base...), trusting(p.srv)...)
	return p.sig.agentOptions(append(opts, extra...)...)
}

// vector records the captured purchase as the vector called name, of verb.
func (p *purchaseCapture) vector(t *testing.T, name, verb string) clientRequestVector {
	t.Helper()
	path, body := sentRequest(t, p.srv)
	ver, _ := body["ver"].(string)
	key, _ := body["idempotency_key"].(string)
	return clientRequestVector{
		Outcome: vectorio.Accepted,
		Name:    name, Verb: verb, Path: path, Ver: ver,
		IdempotencyKey: pinnedOrMinted(key),
		RequesterID:    requesterIDOf(body),
	}
}

// publishesNothing is an Exchange that publishes neither a terms digest nor a
// registration schema — the contract's ordinary pass-through case. It stands in
// for the network read so this corpus records the envelope alone.
type publishesNothing struct{}

func (publishesNothing) ResolveRegistrationRequirements(
	context.Context, string,
) (resolvers.RegistrationRequirements, error) {
	return resolvers.RegistrationRequirements{Verdict: helpers.SchemaNotPublished}, nil
}
