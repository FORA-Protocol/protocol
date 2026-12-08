package harness

import (
	"context"
	"slices"
	"sync"
	"time"
)

// ReplayStore is an in-memory nonce store a test hands to a server as the application's
// replay store: the first SeenOrAdd of a nonce reports it new and records it, every later
// one reports a replay. It ignores expiry; the SDK decides when to call it and with what
// time to live, and the store keeps each time to live it was given for TTLs.
type ReplayStore struct {
	mu   sync.Mutex
	seen map[string]struct{}
	ttls []time.Duration
}

// NewReplayStore returns an empty ReplayStore.
func NewReplayStore() *ReplayStore {
	return &ReplayStore{seen: map[string]struct{}{}}
}

// Seen reports whether nonce was recorded, and records nothing.
func (s *ReplayStore) Seen(_ context.Context, nonce string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.seen[nonce]
	return ok, nil
}

// SeenOrAdd reports whether nonce was already recorded (a replay), and records it when
// it was not.
func (s *ReplayStore) SeenOrAdd(_ context.Context, nonce string, ttl time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ttls = append(s.ttls, ttl)
	if _, ok := s.seen[nonce]; ok {
		return true, nil
	}
	s.seen[nonce] = struct{}{}
	return false, nil
}

// TTLs returns the time to live of every SeenOrAdd call, in call order.
func (s *ReplayStore) TTLs() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.ttls)
}

// ReplayAll is a replay store that reports every nonce as already seen. It forces the
// replay refusal on the first request, so a test does not depend on a client minting
// the same nonce twice.
type ReplayAll struct{}

// Seen reports every nonce as seen.
func (ReplayAll) Seen(context.Context, string) (bool, error) { return true, nil }

// SeenOrAdd reports every nonce as a replay.
func (ReplayAll) SeenOrAdd(context.Context, string, time.Duration) (bool, error) {
	return true, nil
}
