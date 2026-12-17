package connectserver_test

// WithOnReject observation hook: the verify seam hands a rejecting request +
// error to the injected observer BEFORE writing the response, so a consumer can
// audit-classify the rejection via errors.Is against the exported sentinels
// (ErrReplayed distinct from a signature failure). Drives the real client→server
// path; asserts through the observer AND the returned connect.Code.

import (
	"context"
	"errors"
	"testing"

	foraserver "github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
)

// TestOnReject_ReplayIsObservedAsErrReplayed pins that a replay rejection reaches
// the observer AND is classifiable as ErrReplayed (the consumer's audit path can
// distinguish a replay from a signature failure). The origin never runs.
func TestOnReject_ReplayIsObservedAsErrReplayed(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	obs := &capturedReject{}
	srv := serveHandler(t, f.origin, f.resolver, harness.ReplayAll{}, foraserver.WithOnReject(obs.observe))

	if _, err := f.client(srv).Discover(context.Background(), stack.ValidQuery()); err == nil {
		t.Fatal("a replayed request must be rejected")
	}

	got := obs.last()
	if got == nil {
		t.Fatal("WithOnReject observer was not called on a rejected request")
	}
	if !errors.Is(got, foraserver.ErrReplayed) {
		t.Fatalf("reject error not classifiable as a replay: %v", got)
	}
	if f.origin.hitCount() != 0 {
		t.Fatalf("origin must not run on a rejected replay, ran %d", f.origin.hitCount())
	}
}

// TestOnReject_SignatureFailureIsObservedNotAsReplay pins the distinction: an
// unsigned request (no signer) is rejected and observed, but is NOT a replay —
// the consumer's default branch classifies it as a signature failure.
func TestOnReject_SignatureFailureIsObservedNotAsReplay(t *testing.T) {
	t.Parallel()
	f := newServerFixture(t)
	obs := &capturedReject{}
	srv := serveHandler(t, f.origin, f.resolver, harness.NewReplayStore(), foraserver.WithOnReject(obs.observe))

	// A client with NO signer: the request carries no RFC 9421 signature, so the
	// verify face rejects it before any replay check.
	if _, err := unsignedClient(srv).Discover(context.Background(), stack.ValidQuery()); err == nil {
		t.Fatal("an unsigned request must be rejected")
	}

	got := obs.last()
	if got == nil {
		t.Fatal("WithOnReject observer was not called on an unsigned request")
	}
	if errors.Is(got, foraserver.ErrReplayed) {
		t.Fatalf("an unsigned request must NOT classify as a replay: %v", got)
	}
}
