package connect

import (
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// stampVer fills the protocol version only when the caller left it empty: `ver` has a
// single owner, and the caller's own value is theirs.
func stampVer(ver *string) {
	if *ver == "" {
		*ver = helpers.ProtocolVersion
	}
}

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
	stampVer(ver)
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
	stampVer(ver)
	if *requester == nil {
		*requester = configured
	}
}
