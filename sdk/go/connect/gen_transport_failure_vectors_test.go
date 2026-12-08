package connect

// Transport-failure cross-language golden-vector emitter.
//
// The connect-error corpus next door records what a FORA SERVICE says when it refuses:
// a Connect envelope with a code and a typed detail. This one records the other half —
// what reaches a client when the answer did not come from the service at all.
//
// That half matters because the peers on three of these legs sit behind whatever a
// deployment puts in front of them. A load balancer draining, a gateway with no upstream,
// a proxy returning its own HTML page: none of those is a Connect envelope, and the
// difference between "the Exchange declined this" and "nothing answered" is exactly the
// distinction the failure classes exist to carry. Report a momentary 502 as a refusal and
// a caller stops retrying a usage report that would have succeeded a second later —
// the outcome route.go argues at length must not happen.
//
// connect-go already decides this, and it does not guess: for a body it cannot read as an
// envelope, and for an envelope carrying no code, it derives the code from the HTTP
// STATUS (protocol_connect.go, via httpToCode). So the vectors are CAPTURED the same way
// the envelope corpus is — a real connect-go client against a server that answers with
// raw bytes — rather than transcribing that table into three languages. Nothing here
// restates the mapping; if a future connect-go changes it, the drift gate reports it.
//
// Like the other emitters this only compares, and a mismatch leaves a .got file beside the
// corpus (vectorio.Check). It is TEST INFRASTRUCTURE, not the code under test.

import (
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func TestPeerGenerateTransportFailureVectors(t *testing.T) {
	doc := map[string]any{"transport_failures": buildTransportFailureVectors(t)}
	vectorio.Require(t, transportFailureVectorsPath, doc)
}
