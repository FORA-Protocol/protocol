package resolvers_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// ════════════════════════════════════════════════════════════════════════════

// ── wbaFixture ─────────────────────────────────────────────────────────────

// wbaFixture is the setup most WBA key-resolver tests share: one signing key
// ("k1") valid over a window, its thumbprint, and an origin serving a directory
// that lists it.
type wbaFixture struct {
	priv   ed25519.PrivateKey
	jwk    *forav1.JsonWebKey
	tp     string
	origin *wbaOrigin
}

func newWBAFixture(t *testing.T, notBefore, notAfter time.Time) *wbaFixture {
	t.Helper()
	priv, jwk := newSigningKey("k1", notBefore, notAfter)
	origin := newWBAOrigin(t)
	origin.setWBA(marshalWBA(jwk))
	return &wbaFixture{
		priv:   priv,
		jwk:    jwk,
		tp:     mustThumbprint(t, priv.Public().(ed25519.PublicKey)),
		origin: origin,
	}
}

// revoke makes the directory declare its revocation_url and publishes a
// revocation snapshot of the given as_of naming revoked.
func (f *wbaFixture) revoke(asOf time.Time, revoked ...string) {
	f.origin.setWBA(marshalWBAWithRevocation(f.jwk, f.origin.revocationURL()))
	f.origin.setRevocation(marshalRevocation(asOf, revoked...))
}

// revokedResolver revokes the key at wbaAnchor, builds a resolver whose clock reads
// *now, and checks that it reports the key revoked.
func (f *wbaFixture) revokedResolver(t *testing.T, now *time.Time) *resolvers.WBAKeyResolver {
	t.Helper()
	f.revoke(wbaAnchor, f.tp)
	r := wbaResolverTTL(f.origin.Trust, time.Hour, func() time.Time { return *now })
	if _, err := r.Resolve(f.ctx(), f.tp); !errors.Is(err, resolvers.ErrKeyRevoked) {
		t.Fatalf("precondition: want ErrKeyRevoked, got %v", err)
	}
	return r
}

// revokeFromOtherHost points the directory's revocation_url at another host, whose
// list revokes the key: a snapshot the resolver must not follow.
func (f *wbaFixture) revokeFromOtherHost(t *testing.T) {
	t.Helper()
	other := newWBAOrigin(t, harness.Named("exchange"))
	other.setRevocation(marshalRevocation(wbaAnchor, f.tp))
	f.origin.setWBA(marshalWBAWithRevocation(f.jwk, other.revocationURL()))
}

// ctx carries the origin as the Signature-Agent.
func (f *wbaFixture) ctx() context.Context {
	return helpers.WithSignatureAgent(context.Background(), f.origin.url)
}

// ── pollClock ──────────────────────────────────────────────────────────────

// pollClock is a test-local deterministic clock: Now returns the mutable
// current instant; After returns a channel that fires when Advance moves the
// clock to or past the scheduled instant. It provides the same seam as the
// app's DeterministicClock, using the func() time.Time / func(time.Duration)
// <-chan time.Time API the SDK expects.
type pollClock struct {
	mu      sync.Mutex
	now     time.Time
	pending []clockTimer
}

type clockTimer struct {
	fireAt time.Time
	ch     chan time.Time
}

func newPollClock(start time.Time) *pollClock {
	return &pollClock{now: start.UTC()}
}

func (c *pollClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *pollClock) After(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	c.mu.Lock()
	defer c.mu.Unlock()
	if d <= 0 {
		ch <- c.now
		close(ch)
		return ch
	}
	c.pending = append(c.pending, clockTimer{fireAt: c.now.Add(d), ch: ch})
	return ch
}

func (c *pollClock) Advance(d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.mu.Lock()
	c.now = c.now.Add(d)
	due := c.now
	remaining := c.pending[:0]
	for _, t := range c.pending {
		if !t.fireAt.After(due) {
			t.ch <- due
			close(t.ch)
			continue
		}
		remaining = append(remaining, t)
	}
	c.pending = remaining
	c.mu.Unlock()
}

// ── pollSignals ────────────────────────────────────────────────────────────

// pollSignals bridges the WBAKeyResolver's OnPollArmed / OnPollCycle
// determinism seams to a deterministic-clock test, letting it cross exactly
// one revocation-poll boundary without sleeping. Wire armed and cycled into
// WBAKeyResolverOptions, then call crossOne.
type pollSignals struct {
	armedCh  chan struct{}
	cycledCh chan struct{}
}

func newPollSignals() *pollSignals {
	return &pollSignals{
		armedCh:  make(chan struct{}, 1),
		cycledCh: make(chan struct{}, 1),
	}
}

func (p *pollSignals) armed()  { nonBlockingSendW(p.armedCh) }
func (p *pollSignals) cycled() { nonBlockingSendW(p.cycledCh) }

// crossOne waits for the poller to arm its tick timer, advances clk by adv to
// fire it, then waits for the resulting refresh to complete. adv MUST exceed
// the jittered poll interval. No sleeps.
func (p *pollSignals) crossOne(t *testing.T, clk *pollClock, adv time.Duration) {
	t.Helper()
	<-p.armedCh
	clk.Advance(adv)
	<-p.cycledCh
}

func nonBlockingSendW(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
