// Package coalesce runs one call per key for every caller that asks while it runs, the
// way the SDK shares a fetch or a renewal that many requests need at once. It is the
// one user of golang.org/x/sync/singleflight in the SDK: singleflight shares the call,
// but it reads no context, returns its answer as an any, and re-raises a panic where
// no caller can recover it, and each of those needs the same handling at every site.
package coalesce

import (
	"context"
	"fmt"
	"runtime/debug"
	"time"

	"golang.org/x/sync/singleflight"
)

// Group shares the calls of one kind, keyed by a string. The zero value is ready to
// use. A key is held only while its call runs, so a Group keeps nothing between calls,
// whatever the key space.
type Group[V any] struct {
	sf singleflight.Group
}

// Do returns the answer of fn for key. A caller that asks while a call for key is
// running waits for that call's answer instead of starting another.
//
// The shared call runs under a context of its own: the first caller's values, without
// its cancellation, and bounded by limit. Every waiter gets what the shared call
// returns, so the first caller's context ending must not fail the others, and a caller
// with no deadline must not leave the call unbounded. Each caller waits under its own
// context, and when that ends Do returns its error while the call goes on for the
// others.
//
// A panic in fn is the call's error, naming key and the panic value, followed by the
// stack of the goroutine that panicked: singleflight re-raises a panic on a new
// goroutine when a call has waiters, where no caller can recover it and the process
// exits, and the recover here runs before singleflight's own, which would have kept
// the stack.
func (g *Group[V]) Do(
	ctx context.Context, key string, limit time.Duration, fn func(context.Context) (V, error),
) (V, error) {
	// The context is derived inside the call, which runs once for all its callers, so a
	// waiter allocates no timer of its own.
	shared := g.sf.DoChan(key, func() (v any, err error) {
		callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
		defer cancel()
		defer func() {
			if p := recover(); p != nil {
				v, err = nil, fmt.Errorf("%s: panic: %v\n%s", key, p, debug.Stack())
			}
		}()
		return fn(callCtx)
	})
	return wait[V](ctx, shared)
}

// wait returns the answer shared delivers, or ctx's error when ctx ends first.
func wait[V any](ctx context.Context, shared <-chan singleflight.Result) (V, error) {
	var zero V
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case res := <-shared:
		if res.Err != nil {
			return zero, res.Err
		}
		v, _ := res.Val.(V)
		return v, nil
	}
}
