package connect

import (
	"fmt"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"google.golang.org/protobuf/proto"
)

// stampEnvelope fills the two envelope fields the protocol requires on a
// state-mutating call, WITHOUT overwriting what the caller already set.
//
// Fill-when-empty is the whole rule. `ver` has a single owner, so the SDK supplies
// it rather than making every caller reach for the constant. The idempotency key
// is REQUIRED and identifies the action rather than the attempt, so a value the
// caller put there is theirs — discarding it would turn each of their retries into
// a fresh action, which is the double-counting the field exists to prevent.
// WithIdempotencyKey overrides both.
func stampEnvelope(ver, idempotencyKey *string, opts []CallOption) error {
	if *ver == "" {
		*ver = helpers.ProtocolVersion
	}
	key, err := idempotencyKeyFor(opts, *idempotencyKey)
	if err != nil {
		return err
	}
	*idempotencyKey = key
	return nil
}

// stampDiscovery fills the envelope a DISCOVERY call carries, which is the
// mutating envelope minus the idempotency key: pure discovery buys nothing and
// changes nothing, so there is no action for a key to identify.
//
// Both fills are only-when-empty. The caller's own value always wins — the
// message crossed a package boundary as an argument, not as a buffer to fill in —
// and the requester is filled because a query must name one, while the client
// already holds that identity.
func stampDiscovery(ver *string, requester **forav1.Requester, configured *forav1.Requester) {
	if *ver == "" {
		*ver = helpers.ProtocolVersion
	}
	if *requester == nil {
		*requester = configured
	}
}

// cloneRequest copies a caller's message so the SDK can stamp its envelope
// without touching what the caller still holds.
//
// The type assertion cannot fail for a concrete message — proto.Clone returns the
// same dynamic type it was given — but it is checked rather than asserted blind,
// because a silent nil would reach the wire as an empty request. One helper
// rather than four copies of the same three lines.
func cloneRequest[T proto.Message](msg T, op string) (T, error) {
	cloned, ok := proto.Clone(msg).(T)
	if !ok {
		var zero T
		return zero, malformed(op, fmt.Errorf(
			"cloned %T has the wrong type", msg))
	}
	return cloned, nil
}
