package core

import (
	"context"
	"time"
)

// ReplayStore is the narrow nonce-dedup interface the SERVER verify face
// orchestrates over. The SDK owns the replay-CHECK control-flow (it calls SeenOrAdd
// at the correct point in fail-closed verification, so a server face cannot be
// built without it), but owns NO replay state or persistence — the application
// SUPPLIES the store, and the SDK says how long each nonce must be kept. This is the KeyResolver-shaped middle: the SDK
// orchestrates over injected state, exactly as it resolves keys over an injected
// KeyResolver without owning keys (reference-implementation ADR-020 §3).
//
// It lives in package core (not connect) so the client and server faces share
// one interface name and an app defines its store once for both.
type ReplayStore interface {
	// Seen reports whether nonce was already recorded, WITHOUT recording it.
	// The verify face checks all of a multisig request's nonces in a read-only
	// phase before committing any of them, so a request rejected part-way never
	// burns its other signatures' nonces.
	Seen(ctx context.Context, nonce string) (bool, error)
	// SeenOrAdd reports whether nonce was already recorded (a replay → true) and
	// records it with ttl when it is new (→ false). The SDK decides WHEN to call it
	// and passes as ttl the time left until the signature expires: a store keeps
	// the nonce at least that long.
	SeenOrAdd(ctx context.Context, nonce string, ttl time.Duration) (bool, error)
}
