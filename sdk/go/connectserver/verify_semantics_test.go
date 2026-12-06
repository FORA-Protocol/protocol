package connectserver_test

// Contract tests for two verify-face semantics the platform pins (each was a
// platform-integration regression before being encoded here):
//
//  1. KEY SOURCE — every /fora. request is verified at the seam, an unsigned one
//     included. The application chooses where a request's keys come from
//     (WithRequestKeyResolver) and cannot admit a request.
//
//  2. REPLAY NONCE — the replay guard keys on the SIGNATURE (per verified
//     signature: keyid + signature bytes), never on the body digest. An
//     idempotent retry re-signs the same body with a fresh created window and
//     MUST pass the transport gate (the handler dedups per agent via
//     idempotency_key and returns the original result); replaying the exact
//     signed bytes MUST still be rejected.

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// serveHandler serves origin behind the SDK server face on a peer, with the
// resolver and the replay store, followed by extra server options.
func serveHandler(
	t *testing.T, origin forav1connect.ExchangeServiceHandler,
	resolver *helpers.StaticKeyResolver, replay core.ReplayStore,
	extra ...foraserver.ServerOption,
) *harness.Peer {
	t.Helper()
	opts := append([]foraserver.ServerOption{
		foraserver.WithKeyResolver(resolver),
		foraserver.WithReplayStore(replay),
	}, extra...)
	path, h := foraserver.NewExchangeServiceHandler(origin, opts...)
	mux := http.NewServeMux()
	mux.Handle(path, h)
	return harness.NewPeer(t, harness.Serving(mux))
}

// TestServerVerify_DefaultGateRejectsUnsigned pins that every /fora. procedure is verified — an unsigned request is
// seam-rejected fail-closed and never reaches the origin.
func TestServerVerify_DefaultGateRejectsUnsigned(t *testing.T) {
	f := newServerFixture(t)
	srv := f.serve(t, newCountingReplayStore())

	reply := srv.Do(t, unsignedDiscover(t, srv.Target))

	if reply.Status != http.StatusUnauthorized {
		t.Fatalf("default gate: unsigned request status %d, want 401 (seam reject)", reply.Status)
	}
	if bytes.Contains(reply.Body, []byte("origin: unverified caller")) {
		t.Error("default gate must reject at the SEAM, not reach the origin")
	}
}

// unsignedDiscover builds an unsigned POST to the Discover procedure of target.
func unsignedDiscover(t *testing.T, target harness.Target) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		target.URLFor(discoverProcedure),
		bytes.NewReader(discoverBody(t)),
	)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	return req
}

const discoverProcedure = "/fora.v1.ExchangeService/DiscoverResources"

// sigWindow is the created and expires time of a signature, in Unix seconds.
type sigWindow struct{ created, expires int64 }

// signedDiscover builds a signed POST to the Discover procedure over body with
// the given created/expires window.
func signedDiscover(t *testing.T, target harness.Target, f serverFixture, body []byte, w sigWindow) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(
		context.Background(),
		http.MethodPost,
		target.URLFor(discoverProcedure),
		bytes.NewReader(body),
	)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if err := helpers.SignRequest(
		context.Background(),
		req,
		body,
		f.signer,
		helpers.SignOptions{Created: w.created, Expires: w.expires, SignatureAgent: harness.AgentDirectory},
	); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	return req
}

func discoverBody(t *testing.T) []byte {
	t.Helper()
	query := stack.ValidQuery()
	query.Ver = helpers.ProtocolVersion
	raw, err := protojson.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestServerVerify_RequestKeyResolverChoosesTheKeysAndCannotAdmit pins
// WithRequestKeyResolver: the application chooses where a request's keys come from, per
// request, and every /fora. request is still verified. An unsigned request is refused at
// the seam whatever the function answers, so the origin never sees it; a request is
// verified against the key source the function returned, a nil source refuses every
// signature, and the function holds copies, so changing them changes neither what is
// verified nor what the origin reads.
func TestServerVerify_RequestKeyResolverChoosesTheKeysAndCannotAdmit(t *testing.T) {
	f := newServerFixture(t)
	other := newStrangerFixture(t)
	var asked atomic.Int32
	choose := func(source helpers.KeyResolver) foraserver.ServerOption {
		return foraserver.WithRequestKeyResolver(func(r *http.Request, body []byte) helpers.KeyResolver {
			asked.Add(1)
			// Changing the copies must change nothing the verifier reads.
			clear(body)
			r.Header.Set("Signature", "")
			return source
		})
	}
	now := harness.Wall().Unix()
	body := discoverBody(t)

	srv := serveHandler(t, f.origin, other.resolver, newCountingReplayStore(), choose(f.resolver))
	reply := srv.Do(t, signedDiscover(t, srv.Target, f, body, sigWindow{now, now + 60}))
	if reply.Status != http.StatusOK {
		t.Fatalf("a request signed under the key the function chose: status %d, want 200", reply.Status)
	}
	if reply := srv.Do(t, unsignedDiscover(t, srv.Target)); reply.Status != http.StatusUnauthorized {
		t.Fatalf("an unsigned request: status %d, want 401 whatever the function answers", reply.Status)
	}
	if asked.Load() == 0 {
		t.Fatal("the function was never asked")
	}
	if got := f.origin.hitCount(); got != 1 {
		t.Fatalf("the origin ran %d times, want only for the signed request", got)
	}

	// A request key resolver replaces WithKeyResolver: the one the fixture would trust
	// does not matter when the function answers with a source that does not know the key.
	srv = serveHandler(t, f.origin, f.resolver, newCountingReplayStore(), choose(other.resolver))
	reply = srv.Do(t, signedDiscover(t, srv.Target, f, body, sigWindow{now, now + 60}))
	if reply.Status != http.StatusUnauthorized {
		t.Fatalf("a key the chosen source does not know: status %d, want 401", reply.Status)
	}

	// A nil answer is no key source at all.
	srv = serveHandler(t, f.origin, f.resolver, newCountingReplayStore(), choose(nil))
	reply = srv.Do(t, signedDiscover(t, srv.Target, f, body, sigWindow{now, now + 60}))
	if reply.Status != http.StatusUnauthorized {
		t.Fatalf("no key source: status %d, want 401", reply.Status)
	}
}

// TestServerVerify_ResignedIdempotentRetryPasses pins the replay-nonce
// semantics: the same body re-signed with a fresh window is a NEW signature and
// must pass the gate; replaying the exact signed bytes must be rejected.
func TestServerVerify_ResignedIdempotentRetryPasses(t *testing.T) {
	f := newServerFixture(t)
	store := newCountingReplayStore()
	srv := f.serve(t, store)

	body := discoverBody(t)
	// The server checks freshness against the wall clock, so the windows start there.
	now := harness.Wall().Unix()

	// First attempt.
	if reply := srv.Do(
		t,
		signedDiscover(t, srv.Target, f, body, sigWindow{now, now + 60}),
	); reply.Status != http.StatusOK {
		t.Fatalf("first signed request: status %d, want 200", reply.Status)
	}

	// Idempotent retry: SAME body, FRESH window → new signature bytes. Must pass.
	if reply := srv.Do(
		t,
		signedDiscover(t, srv.Target, f, body, sigWindow{now + 1, now + 61}),
	); reply.Status != http.StatusOK {
		t.Fatalf(
			"re-signed idempotent retry must pass the transport gate (handler owns dedup); status %d, want 200",
			reply.Status,
		)
	}

	// Exact replay of the first signed request: same signature bytes → rejected.
	if reply := srv.Do(
		t,
		signedDiscover(t, srv.Target, f, body, sigWindow{now, now + 60}),
	); reply.Status != http.StatusUnauthorized {
		t.Fatalf("exact signature replay must be rejected; status %d, want 401", reply.Status)
	}
}

// recordingReplayStore keeps the ttl each nonce was recorded with.
type recordingReplayStore struct {
	*countingReplayStore
	mu   sync.Mutex
	ttls []time.Duration
}

func (r *recordingReplayStore) SeenOrAdd(ctx context.Context, nonce string, ttl time.Duration) (bool, error) {
	r.mu.Lock()
	r.ttls = append(r.ttls, ttl)
	r.mu.Unlock()
	return r.countingReplayStore.SeenOrAdd(ctx, nonce, ttl)
}

// TestServerVerify_ReplayNonceIsKeptUntilTheSignatureExpires pins how long the store is
// told to remember a nonce: until the signature can no longer verify (its expiry, which
// is inclusive to the second), so a replay is refused for as long as it would verify,
// and never for less than a second.
func TestServerVerify_ReplayNonceIsKeptUntilTheSignatureExpires(t *testing.T) {
	f := newServerFixture(t)
	for _, lifetime := range []int64{60, 120, 300} {
		store := &recordingReplayStore{countingReplayStore: newCountingReplayStore()}
		srv := serveHandler(t, f.origin, f.resolver, store)
		now := harness.Wall().Unix()
		reply := srv.Do(t, signedDiscover(t, srv.Target, f, discoverBody(t), sigWindow{now, now + lifetime}))
		if reply.Status != http.StatusOK {
			t.Fatalf("lifetime %ds: status %d, want 200", lifetime, reply.Status)
		}
		if len(store.ttls) != 1 {
			t.Fatalf("lifetime %ds: the store recorded %d nonces, want 1", lifetime, len(store.ttls))
		}
		got := store.ttls[0]
		want := time.Duration(lifetime) * time.Second
		if got < want-2*time.Second || got > want+2*time.Second {
			t.Fatalf("lifetime %ds: ttl = %v, want about %v, the time left until the signature expires", lifetime, got, want)
		}
	}
}

// TestServerVerify_ARequiredReplayStore pins that no handler is built without one.
func TestServerVerify_ARequiredReplayStore(t *testing.T) {
	f := newServerFixture(t)
	for name, build := range map[string]func(){
		"exchange": func() { foraserver.NewExchangeServiceHandler(f.origin, foraserver.WithKeyResolver(f.resolver)) },
		"broker":   func() { foraserver.NewBrokerServiceHandler(nil, foraserver.WithKeyResolver(f.resolver)) },
		"catalog":  func() { foraserver.NewCatalogServiceHandler(nil, foraserver.WithKeyResolver(f.resolver)) },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("a handler built without a ReplayStore must panic")
				}
			}()
			build()
		})
	}
}

// TestServerVerify_MaxSignatureAgeTightens pins that WithMaxSignatureAge lowers how long
// a signature may live (expires − created): a window over it is refused and one at it is
// accepted. helpers.MaxAcceptedSignatureLifetime, the ceiling no option raises, is held by
// the helpers tests, which can sign a window the signer itself refuses.
func TestServerVerify_MaxSignatureAgeTightens(t *testing.T) {
	f := newServerFixture(t)
	srv := serveHandler(t, f.origin, f.resolver, newCountingReplayStore(), foraserver.WithMaxSignatureAge(30*time.Second))
	now := harness.Wall().Unix()
	if reply := srv.Do(t, signedDiscover(t, srv.Target, f, discoverBody(t), sigWindow{now, now + 31})); reply.Status !=
		http.StatusUnauthorized {
		t.Fatalf("a window over the maximum: status %d, want 401", reply.Status)
	}
	if reply := srv.Do(t, signedDiscover(t, srv.Target, f, discoverBody(t), sigWindow{now + 1, now + 31})); reply.Status !=
		http.StatusOK {
		t.Fatalf("a window equal to the maximum: status %d, want 200", reply.Status)
	}
}

// TestServerVerify_InterceptorsCannotAdmitAnInvalidRequest pins the order of the handler's
// stack: an application interceptor runs outside validation, so a request it breaks is
// refused before the origin sees it, and the origin runs for the same request unchanged.
func TestServerVerify_InterceptorsCannotAdmitAnInvalidRequest(t *testing.T) {
	f := newServerFixture(t)
	breaking := connectrpc.UnaryInterceptorFunc(func(next connectrpc.UnaryFunc) connectrpc.UnaryFunc {
		return func(ctx context.Context, req connectrpc.AnyRequest) (connectrpc.AnyResponse, error) {
			if query, ok := req.Any().(*forav1.ResourceQuery); ok {
				query.Exchange = "not a domain"
			}
			return next(ctx, req)
		}
	})
	now := harness.Wall().Unix()
	body := discoverBody(t)

	plain := serveHandler(t, f.origin, f.resolver, newCountingReplayStore())
	if reply := plain.Do(t, signedDiscover(t, plain.Target, f, body, sigWindow{now, now + 60})); reply.Status !=
		http.StatusOK {
		t.Fatalf("without the interceptor: status %d, want 200", reply.Status)
	}
	hits := f.origin.hitCount()

	broken := serveHandler(t, f.origin, f.resolver, newCountingReplayStore(), foraserver.WithInterceptors(breaking))
	if reply := broken.Do(t, signedDiscover(t, broken.Target, f, body, sigWindow{now + 1, now + 61})); reply.Status !=
		http.StatusBadRequest {
		t.Fatalf("with the breaking interceptor: status %d, want 400", reply.Status)
	}
	if got := f.origin.hitCount(); got != hits {
		t.Fatalf("the origin ran %d more times for a request an interceptor broke", got-hits)
	}
}
