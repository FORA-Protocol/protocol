package connectserver_test

// The per-request read cap. It bounds two different quantities, and a caller can
// exhaust the server through either, so both are exercised here:
//
//   - the RAW body, capped outside the verify face, because verification buffers
//     the whole body to check a signature over the exact bytes and therefore runs
//     before the caller is known. An UNAUTHENTICATED caller reaches only this one.
//   - the DECOMPRESSED Connect message, capped by the generated handler, because
//     Connect decompresses every request and the wire rules do not bound that work.
//
// The cap is also composed INSIDE request-id, so a refusal still correlates.

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// postRaw sends bytes straight at a procedure of target, bypassing the Connect client, so
// the test controls the body size exactly. Unsigned on purpose: the raw-body bound must
// bite before verification can, which is the whole point of where it sits.
func postRaw(t *testing.T, target harness.Target, procedure string, body []byte) harness.Reply {
	t.Helper()
	req, err := http.NewRequestWithContext(
		t.Context(), http.MethodPost, target.URLFor(procedure), bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	return target.Do(t, req)
}

// oversizeJSON builds a syntactically valid PushResources body of at least n bytes.
func oversizeJSON(n int) []byte {
	return fmt.Appendf(nil,
		`{"ver":%q,"exchange":%q,"tenant_id":"t","entries":[{"domain":"publisher.test","path":"/%s"}]}`,
		helpers.ProtocolVersion, vectorio.ExchangeHost, strings.Repeat("a", n))
}

func TestReadCap_OversizeBodyIsRefusedBeforeTheOriginRuns(t *testing.T) {
	t.Parallel()
	origin := &catalogEcho{}
	const capBytes = 64 << 10
	srv := mountCatalog(t, origin, foraserver.WithMaxRequestBytes(capBytes))

	resp := postRaw(t, srv.Target, "/fora.v1.CatalogService/PushResources", oversizeJSON(capBytes*2))

	// Assert the SPECIFIC refusal, not merely "not 200": an unsigned request is
	// refused anyway, so a status check alone would pass with no cap at all.
	if resp.Status != http.StatusRequestEntityTooLarge {
		t.Fatalf("over-cap body: status = %d, want 413 — the read cap did not bite", resp.Status)
	}
	if !strings.Contains(string(resp.Body), "resource_exhausted") {
		t.Errorf("over-cap body was not classified resource_exhausted: %s", resp.Body)
	}
	if hits, _ := origin.snapshot(); hits != 0 {
		t.Errorf("origin ran %d times on an over-cap body — the cap must refuse before the origin", hits)
	}
	// Request-id is composed OUTSIDE the cap so a refusal still correlates in the
	// reject-path logs. A 413 that cannot be traced would regress the property the
	// request-id ordering exists to give.
	if resp.Header.Get("X-Request-ID") == "" {
		t.Error("the refusal carries no X-Request-ID — the body cap was composed outside request-id")
	}
}

func TestReadCap_BodyWithinTheCapStillReachesVerification(t *testing.T) {
	t.Parallel()
	origin := &catalogEcho{}
	srv := mountCatalog(t, origin, foraserver.WithMaxRequestBytes(64<<10))

	// Comfortably under the cap, and unsigned: it must get PAST the size gate and
	// be refused by verification instead. Proves the cap is not refusing everything.
	resp := postRaw(t, srv.Target, "/fora.v1.CatalogService/PushResources", oversizeJSON(128))

	if resp.Status != http.StatusUnauthorized {
		t.Fatalf("under-cap unsigned push: status = %d, want 401 — it must reach verification, "+
			"not be refused by the size gate", resp.Status)
	}
	if !strings.Contains(string(resp.Body), "unauthenticated") {
		t.Errorf("an unsigned push was not refused by verification: %s", resp.Body)
	}
	if hits, _ := origin.snapshot(); hits != 0 {
		t.Errorf("origin ran %d times on an unsigned push", hits)
	}
}

// gzipCatalogClient builds a SIGNED catalog client that compresses what it sends,
// mounted against a server holding the matching key.
//
// Signed is not a detail here, it is the only way to reach the second bound at all:
// verify sits between the raw read and Connect's decoder, so an unsigned caller is
// refused before anything is decompressed — which is precisely what the raw bound
// exists to cover, and why the two bounds need separate cases.
//
// It is a generated Connect client over the signing transport, because the SDK's own
// client offers no way to compress.
func gzipCatalogClient(
	t *testing.T, origin *catalogEcho, opts ...foraserver.ServerOption,
) forav1connect.CatalogServiceClient {
	t.Helper()
	f := newServerFixture(t)
	srv := mountCatalog(t, origin, append([]foraserver.ServerOption{
		foraserver.WithKeyResolver(f.resolver), foraserver.WithReplayStore(newCountingReplayStore()),
	}, opts...)...)
	signing := core.NewSigningTransport(f.signer, harness.OwnTransport(t, srv.Target),
		core.WithSignatureAgent(harness.AgentDirectory))
	return forav1connect.NewCatalogServiceClient(harness.ClientOver(t, signing), srv.URL, connectrpc.WithSendGzip())
}

// inflatingPush is a CONFORMANT push — 256 entries, the wire maximum, each with a
// full-length path — built from one repeated byte so it is tiny compressed and
// large decoded. That it is conformant is the point: the cap models the cost of
// checking a submission, not its legality, so the shape that reaches it is an
// ordinary large batch rather than a malformed one.
func inflatingPush() *forav1.PushResourcesRequest {
	req := &forav1.PushResourcesRequest{
		Ver: helpers.ProtocolVersion, Exchange: vectorio.ExchangeHost,
		TenantId: "tenant-1",
	}
	for i := 0; i < 256; i++ {
		req.Entries = append(req.Entries, &forav1.ResourceEntry{
			Domain: "publisher.test",
			Path:   "/" + strings.Repeat("a", 2047),
			Terms: []*forav1.LicenseTerm{{
				Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED,
				Pricing:   &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FREE, Rate: "0"},
			}},
		})
	}
	return req
}

// The SECOND bound: a request small enough on the wire to pass the raw read and
// large enough to exhaust the cap once Connect has decompressed it. This is the
// case the 4 MiB default's rationale is written about — a gzip body inflates
// roughly a thousandfold — and the only shape that can tell the two bounds apart,
// since an uncompressed body is measured the same by both.
//
// Deleting connectrpc.WithReadMaxBytes from the handler options leaves every other
// case in this file green and turns this one red.
func TestReadCap_CompressedRequestIsRefusedOnceInflated(t *testing.T) {
	t.Parallel()
	origin := &catalogEcho{}
	client := gzipCatalogClient(t, origin, foraserver.WithMaxRequestBytes(64<<10))

	_, err := client.PushResources(context.Background(), connectrpc.NewRequest(inflatingPush()))

	if err == nil {
		t.Fatal("a message that only fits before it is decompressed must be refused")
	}
	if got := connectrpc.CodeOf(err); got != connectrpc.CodeResourceExhausted {
		t.Fatalf("inflated over-cap message: code = %v, want resource_exhausted (err=%v)", got, err)
	}
	if hits, _ := origin.snapshot(); hits != 0 {
		t.Errorf("origin ran %d times on a message that only fits compressed", hits)
	}
}

// The control. A compressed request under BOTH bounds must be applied normally —
// without it, a handler that refused every compressed request, or one whose cap was
// simply far too low, would pass the case above.
func TestReadCap_CompressedRequestWithinBothBoundsIsApplied(t *testing.T) {
	t.Parallel()
	origin := &catalogEcho{}
	client := gzipCatalogClient(t, origin, foraserver.WithMaxRequestBytes(64<<10))

	resp, err := client.PushResources(context.Background(), connectrpc.NewRequest(validPush()))
	if err != nil {
		t.Fatalf("under-cap compressed push: %v", err)
	}
	if resp.Msg.GetAccepted() != 1 {
		t.Errorf("accepted = %d, want 1", resp.Msg.GetAccepted())
	}
	if hits, _ := origin.snapshot(); hits != 1 {
		t.Errorf("origin ran %d times, want 1 — a compressed request within both bounds is ordinary", hits)
	}
}

func TestReadCap_DefaultIsAppliedAndNonPositiveRestoresIt(t *testing.T) {
	t.Parallel()
	if foraserver.DefaultMaxRequestBytes <= 0 {
		t.Fatalf("DefaultMaxRequestBytes = %d, want a positive cap", foraserver.DefaultMaxRequestBytes)
	}
	origin := &catalogEcho{}
	// A non-positive override must restore the default, never disable the cap:
	// a handler reading without a bound is the state the option exists to prevent.
	srv := mountCatalog(t, origin, foraserver.WithMaxRequestBytes(0))

	resp := postRaw(t, srv.Target, "/fora.v1.CatalogService/PushResources",
		oversizeJSON(foraserver.DefaultMaxRequestBytes+(1<<20)))

	if resp.Status != http.StatusRequestEntityTooLarge {
		t.Fatalf("WithMaxRequestBytes(0): status = %d, want 413 — a non-positive value must "+
			"restore the default, never disable the cap", resp.Status)
	}
	if hits, _ := origin.snapshot(); hits != 0 {
		t.Errorf("origin ran %d times past the default cap", hits)
	}
}

// The Exchange and Broker bindings compose the same stack, so the cap must be on
// all three — the gap this closes was never Catalog-specific.
func TestReadCap_AppliesToEveryHandlerBinding(t *testing.T) {
	t.Parallel()
	const capBytes = 32 << 10
	opt, store := foraserver.WithMaxRequestBytes(capBytes), foraserver.WithReplayStore(newCountingReplayStore())

	exchangePath, exchangeHandler := foraserver.NewExchangeServiceHandler(
		forav1connect.UnimplementedExchangeServiceHandler{}, opt, store)
	brokerPath, brokerHandler := foraserver.NewBrokerServiceHandler(
		forav1connect.UnimplementedBrokerServiceHandler{}, opt, store)
	catalogPath, catalogHandler := foraserver.NewCatalogServiceHandler(
		forav1connect.UnimplementedCatalogServiceHandler{}, opt, store)

	for _, tc := range []struct {
		name, procedure string
		mountPath       string
		handler         http.Handler
	}{
		{"exchange", "/fora.v1.ExchangeService/DiscoverResources", exchangePath, exchangeHandler},
		{"broker", "/fora.v1.BrokerService/DiscoverResources", brokerPath, brokerHandler},
		{"catalog", "/fora.v1.CatalogService/PushResources", catalogPath, catalogHandler},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mux := http.NewServeMux()
			mux.Handle(tc.mountPath, tc.handler)
			srv := harness.NewPeer(t, harness.Serving(mux))

			resp := postRaw(t, srv.Target, tc.procedure, oversizeJSON(capBytes*2))
			if resp.Status != http.StatusRequestEntityTooLarge {
				t.Errorf("%s: status = %d, want 413 — this binding has no read cap", tc.name, resp.Status)
			}
		})
	}
}
