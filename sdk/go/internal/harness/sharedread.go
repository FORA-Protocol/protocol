package harness

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// SharedRead is one public face of the SDK whose concurrent calls share a single read of
// a peer while it runs, as the resolvers and the Renewer share theirs: how the three
// scenarios of a shared read run on every such face, written once. A face supplies one
// call through it, the gate its peer holds that read at, and the count of reads that
// reached the peer.
type SharedRead struct {
	// Call makes one call through the face under ctx. It returns the call's failure, or
	// an error of its own when the call succeeded with a wrong answer.
	Call func(ctx context.Context) error
	// Gate holds the read the face makes at its peer (Peer.Hold).
	Gate *Gate
	// Reads reports how many reads reached the peer.
	Reads func() int
}

// RunSharedReadScenarios runs each scenario of a shared read as a subtest, on a face
// newFace builds afresh for it: a burst of callers makes one read; a caller that ends
// its own context does not end the read the others wait for; a caller's own deadline
// ends its wait.
func RunSharedReadScenarios(t *testing.T, newFace func(t *testing.T) SharedRead) {
	t.Helper()
	t.Run("a burst makes one read", func(t *testing.T) { newFace(t).RequireOneReadForABurst(t) })
	t.Run("the first caller's end spares the others", func(t *testing.T) {
		newFace(t).RequireWaitersOutliveTheFirstCaller(t)
	})
	t.Run("a caller's own deadline ends its wait", func(t *testing.T) { newFace(t).RequireOwnDeadline(t) })
}

// burstSize is how many callers a burst starts at once.
const burstSize = 12

// RequireOneReadForABurst starts a burst of callers while the gate holds the first
// read, then opens it: every caller succeeds, and one read reached the peer.
func (s SharedRead) RequireOneReadForABurst(t *testing.T) {
	t.Helper()
	var wg sync.WaitGroup
	errs := make([]error, burstSize)
	for i := range burstSize {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = s.Call(context.Background())
		}()
	}
	<-s.Gate.Reached()
	s.Gate.Open()
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d of the burst: %v", i+1, err)
		}
	}
	if n := s.Reads(); n != 1 {
		t.Fatalf("a burst of %d callers made %d reads, want 1", burstSize, n)
	}
}

// RequireWaitersOutliveTheFirstCaller starts a first caller, and once the gate holds
// its read, a second; then it ends the first caller's context and opens the gate. The
// first caller gets its own context's end, the second succeeds, and one read reached
// the peer: the read did not end with the context of the caller that started it.
func (s SharedRead) RequireWaitersOutliveTheFirstCaller(t *testing.T) {
	t.Helper()
	firstCtx, cancelFirst := context.WithCancel(context.Background())
	defer cancelFirst()
	first := make(chan error, 1)
	go func() { first <- s.Call(firstCtx) }()
	<-s.Gate.Reached()
	// The second caller waits for the held read, or, if it starts late, finds what that
	// read left; either way the one read answers it.
	second := make(chan error, 1)
	go func() { second <- s.Call(context.Background()) }()
	cancelFirst()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("the caller whose context ended: %v, want context.Canceled", err)
	}
	s.Gate.Open()
	if err := <-second; err != nil {
		t.Fatalf("a caller with a live context must still be answered: %v", err)
	}
	if n := s.Reads(); n != 1 {
		t.Fatalf("the callers made %d reads, want 1: the first caller's end must not end the read", n)
	}
}

// ownDeadline is the deadline of the caller RequireOwnDeadline waits with.
const ownDeadline = 200 * time.Millisecond

// RequireOwnDeadline holds a first caller's read, and starts a second caller with a
// deadline of its own: the second stops waiting when that deadline ends, with the
// deadline as the reason, while the read is still held.
func (s SharedRead) RequireOwnDeadline(t *testing.T) {
	t.Helper()
	go func() { _ = s.Call(context.Background()) }()
	<-s.Gate.Reached()
	ctx, cancel := context.WithTimeout(context.Background(), ownDeadline)
	defer cancel()
	start := Wall()
	err := s.Call(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want the caller's own deadline as the reason", err)
	}
	if elapsed := time.Since(start); elapsed > 10*ownDeadline {
		t.Fatalf("returned after %v; the caller's deadline of %v was not honoured", elapsed, ownDeadline)
	}
}
