// Package coalesce runs one call per key for every caller that asks while it runs, the
// way the SDK shares a fetch or a renewal that many requests need at once. It is the
// one user of golang.org/x/sync/singleflight in the SDK: singleflight shares the call,
// but it reads no context, returns its answer as an any, and re-raises a panic where
// no caller can recover it, and each of those needs the same handling at every site.
package coalesce

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// Group shares the calls of one kind, keyed by a string. The zero value is ready to
// use. A key is held only while its call runs, so a Group keeps nothing between calls,
// whatever the key space.
type Group[V any] struct {
	sf singleflight.Group

	// mu guards running, the keys whose call has started and not returned. Join reads
	// it and joins under mu, and a call leaves it under mu before it returns, so a key
	// Join finds in it is still held by singleflight.
	mu      sync.Mutex
	running map[string]struct{}
}

// errNotJoined is the answer of the call Join hands singleflight, which runs only if no
// call for its key was running, and Join asks only when one is.
var errNotJoined = errors.New("coalesce: no call to join")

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
		g.mark(key)
		defer g.unmark(key)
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

// Join waits, under ctx, for the answer of the call for key that is running, and
// reports true with it. When no call for key is running it reports false at once and
// starts none: a caller that may not start a call of its own still shares one that
// another caller started.
func (g *Group[V]) Join(ctx context.Context, key string) (V, bool, error) {
	g.mu.Lock()
	_, running := g.running[key]
	var shared <-chan singleflight.Result
	if running {
		shared = g.sf.DoChan(key, func() (any, error) { return nil, errNotJoined })
	}
	g.mu.Unlock()
	if !running {
		var zero V
		return zero, false, nil
	}
	v, err := wait[V](ctx, shared)
	return v, true, err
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

func (g *Group[V]) mark(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.running == nil {
		g.running = map[string]struct{}{}
	}
	g.running[key] = struct{}{}
}

func (g *Group[V]) unmark(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.running, key)
}
