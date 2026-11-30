package resolvers_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// The content leg's refusals before any dial, driven through its public surface. The
// cases that reach an edge are peer tests (contentfetch_peer_test.go).

// popSigner is the application-supplied ProofSigner seam. The SDK never holds a
// key; this is the caller composing one.
type popSigner struct {
	signer  helpers.Signer
	pub     ed25519.PublicKey
	created int64
	expires int64
	err     error
}

func (p popSigner) SignFetch(ctx context.Context, target string) (helpers.AgentBinding, error) {
	if p.err != nil {
		return helpers.AgentBinding{}, p.err
	}
	return helpers.SignAgentBinding(ctx, p.signer, p.pub, helpers.PoPOptions{
		URL: target, Created: p.created, Expires: p.expires, SignatureAgent: "https://agent.example",
	})
}

func newPopSigner(t *testing.T) popSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate agent key: %v", err)
	}
	thumb, err := helpers.Thumbprint(pub)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	signer, err := helpers.NewEd25519Signer(thumb, priv)
	if err != nil {
		t.Fatalf("build signer: %v", err)
	}
	now := time.Now().Unix()
	return popSigner{signer: signer, pub: pub, created: now, expires: now + 30}
}

// A URL that does not survive re-serialization is refused BEFORE anything is
// signed or sent, because the proof covers the verbatim string and a mismatch
// would surface at the edge as an undifferentiated 403.
//
// The refusals in this file come before any dial, so no edge is served: the URL
// names a host that does not resolve, and a fetch that went on to dial it would
// fail at the transport, as FetchUnreachable, instead of the class each asserts.
func TestContentFetcher_RefusesANonRoundTripStableURLWithoutSending(t *testing.T) {
	// A RAW space in the path. The signed-URL contract covers scheme/host/path as
	// opaque bytes, so an Exchange can mint exactly this — but the request line
	// escapes it to %20, so the bytes sent would not be the bytes the proof covers.
	// (A percent-escape does NOT trip this: the URL value preserves the raw path.)
	_, err := resolvers.NewContentFetcher(resolvers.ContentFetchOptions{}).
		Fetch(context.Background(), "https://edge.invalid/a b/doc", newPopSigner(t))
	if err == nil {
		t.Fatal("expected the unstable URL to be refused")
	}
	var ferr *resolvers.FetchError
	if !errors.As(err, &ferr) || ferr.Failure != resolvers.FetchMalformed {
		t.Errorf("error = %v, want a FetchMalformed FetchError", err)
	}
}

// The proof is minted after the URL check, so a signer failure means nothing left
// the process.
func TestContentFetcher_UnsignableProofSendsNothing(t *testing.T) {
	custodyDown := errors.New("custody backend unavailable")
	signer := newPopSigner(t)
	signer.err = custodyDown

	_, err := resolvers.NewContentFetcher(resolvers.ContentFetchOptions{}).
		Fetch(context.Background(), "https://edge.invalid/doc", signer)
	var ferr *resolvers.FetchError
	if !errors.As(err, &ferr) || ferr.Failure != resolvers.FetchNotSignable {
		t.Fatalf("error = %v, want a FetchNotSignable FetchError", err)
	}
	if !errors.Is(err, custodyDown) {
		t.Error("the custody cause must stay reachable through errors.Is")
	}
}

// hangingSigner stands in for a custody backend that has stopped answering: it
// blocks until the context it was given is done, and reports why.
type hangingSigner struct{}

func (hangingSigner) SignFetch(ctx context.Context, _ string) (helpers.AgentBinding, error) {
	<-ctx.Done()
	return helpers.AgentBinding{}, ctx.Err()
}

// The fetch deadline covers PROOF MINTING, not just the round trip.
//
// The proof is minted while the request is being built, and a ProofSigner is
// application code that may reach a custody backend bounded only by that backend's
// own client. So the deadline is derived before the request is built rather than
// around the transport: derived after, "bounds one content fetch" would be untrue
// against a degraded custody service, and a batch would pay that cost once per
// item with nothing to stop it.
//
// The sibling option test bounds a slow EDGE, which the transport's own deadline
// already handles — it stays green if the ordering here is reversed. This one
// blocks in the signer, which is the only place that tells the two apart.
func TestContentFetcher_TheDeadlineCoversProofMinting(t *testing.T) {
	f := resolvers.NewContentFetcher(resolvers.ContentFetchOptions{Timeout: 50 * time.Millisecond})

	// Run off the test goroutine and give up on our own terms. The failure this
	// guards against is not a slow fetch, it is one that NEVER RETURNS: the signer
	// waits on a context that, without the deadline, nothing ever cancels. Called
	// inline, a regression would hang until the whole suite panicked ten minutes
	// later; here it is a named failure in five seconds.
	type result struct {
		err error
	}
	done := make(chan result, 1)
	go func() {
		_, err := f.Fetch(context.Background(), "https://edge.invalid/doc?agent_id=tp", hangingSigner{})
		done <- result{err: err}
	}()

	var err error
	select {
	case r := <-done:
		err = r.err
	case <-time.After(5 * time.Second):
		t.Fatal("Fetch never returned; the configured deadline did not cover proof minting")
	}

	if err == nil {
		t.Fatal("a signer that never answers must not produce a successful fetch")
	}
	// The classification a caller branches on: no request left, so this is not a
	// refusal by the edge and not a transport failure.
	var fe *resolvers.FetchError
	if !errors.As(err, &fe) {
		t.Fatalf("error = %v, want a *FetchError", err)
	}
	if fe.Failure != resolvers.FetchNotSignable {
		t.Errorf("failure = %v, want FetchNotSignable", fe.Failure)
	}
	// The load-bearing assertion. Without it this test would pass on any signer
	// error at all, rather than on the CONFIGURED deadline being what stopped it.
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want the configured deadline to be the cause", err)
	}
}
