// Package verifiedctx holds the context slot that carries the verified signatures of a
// request from the verifying transport to its handler.
//
// It is internal so that only the SDK's own verify faces can fill the slot: a handler
// that reads it through helpers.FromContext can rely on a signature having been
// checked. The value is held as any, because package helpers reads the slot and this
// package must not import it.
package verifiedctx

import "context"

type key struct{}

// With returns a copy of ctx carrying signatures, the verified signatures of a request
// in header order.
func With(ctx context.Context, signatures any) context.Context {
	return context.WithValue(ctx, key{}, signatures)
}

// From returns what With stored in ctx, or nil.
func From(ctx context.Context) any { return ctx.Value(key{}) }
