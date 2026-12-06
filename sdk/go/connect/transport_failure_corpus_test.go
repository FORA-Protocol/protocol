package connect

// Go replay of the transport-failure corpus (transport-failure-vectors.json).
//
// The corpus is the cross-language contract for what class an answer that did NOT come
// from the service falls into, so Go replays it too rather than only emitting it — a
// corpus its own oracle does not consume proves nothing about the oracle.
//
// What it holds is one distinction: a gateway draining is transient and a service saying
// no is final. Collapse them and a caller either retries a refusal forever or drops a
// usage report over a momentary outage.

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// loadTransportFailures reads the committed corpus and the capture it must match in
// length, so row i of one is row i of the other.
func loadTransportFailures(t *testing.T) (committed, fresh []transportFailureVector) {
	t.Helper()
	var doc struct {
		TransportFailures []transportFailureVector `json:"transport_failures"`
	}
	if err := vectorio.Load(transportFailureVectorsPath, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.TransportFailures) == 0 {
		t.Fatalf("%s carries no vectors — the replay would assert nothing", transportFailureVectorsPath)
	}
	fresh = buildTransportFailureVectors(t)
	if len(fresh) != len(doc.TransportFailures) {
		t.Fatalf("the committed corpus has %d vectors and a fresh capture has %d",
			len(doc.TransportFailures), len(fresh))
	}
	return doc.TransportFailures, fresh
}

func TestTransportFailureCorpusReplay(t *testing.T) {
	committed, fresh := loadTransportFailures(t)
	var retryable, final int
	for i, want := range committed {
		t.Run(want.Name, func(t *testing.T) { assertTransportFailure(t, i, fresh[i], want) })
		if want.Retryable {
			retryable++
		} else {
			final++
		}
	}
	// Both sides present, or the corpus asserts only half a distinction.
	if retryable == 0 || final == 0 {
		t.Errorf("corpus carries %d retryable and %d final vectors; both are needed",
			retryable, final)
	}
}

// assertTransportFailure checks row i: the capture matches it, and the client's
// failure carries its code and status.
func assertTransportFailure(t *testing.T, i int, got, want transportFailureVector) {
	t.Helper()
	if got != want {
		t.Errorf("captured %+v, committed %+v", got, want)
	}
	// The label and the consequence are pinned together: a replay comparing only
	// the string would still pass if the two classes swapped meanings.
	if want.Retryable != (want.Kind == CallUnreachable.String()) {
		t.Errorf("kind %q and retryable %v disagree", want.Kind, want.Retryable)
	}
	// An answer that did not come from the service still came from a peer: its
	// status is classified by its code, and that code is the failure's Code. The
	// status itself rides beside it.
	callErr := transportFailureCallError(t, i)
	if got := vectorio.Outcome(callErr.ReasonOf()); got != want.Outcome {
		t.Errorf("outcome = %q, want %q", got, want.Outcome)
	}
	if callErr.Status != want.Status {
		t.Errorf("status = %d, want %d", callErr.Status, want.Status)
	}
}
