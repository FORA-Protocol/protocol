package stack

import (
	"crypto/x509"
	"errors"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
)

// guardReason is the token of the guard's refusal of a blocked address (sdk/parity/reasons.json).
const guardReason = "address_refused"

// KeepGuard checks that the trust parameter sits under the SSRF guard, never in its
// place. It runs one subtest per leg, each against a Blocked address, with the trust
// parameter set to a pool that holds one self-signed certificate the server does not
// present.
//
// The parameter replaces the roots a leg trusts and nothing else. So a guarded leg must
// still refuse the loopback target with the guard's own refusal, an error naming the
// "SSRF guard" with the reason token address_refused, and the server must accept no
// connection. The peer suite cannot show this: its peer has an address the guard
// passes, so a leg that dropped the guard when the parameter is set would still reach
// it. A leg built without the guard by design (Leg.Unguarded) dials loopback, so for it
// the subtest checks that it accepted the pool and opened a connection. That is also
// the check that the server counts the connections it is sent.
//
// The subtest then sets the trust parameter to a pool that holds no certificate. The
// leg must refuse with trust.ErrEmptyPool and open no connection, guarded or not: an
// empty pool is never read as the system pool. A leg whose roots sit in its own base
// (Leg.RootsInOwnBase) takes no trust parameter, so it is not driven that way. This
// case needs no peer, so the peer suite does not repeat it.
func KeepGuard(t *testing.T, legs []harness.Leg) {
	t.Helper()
	roots := harness.UnpresentedRoots(t)
	for _, leg := range legs {
		t.Run(leg.Name, func(t *testing.T) {
			keepsGuard(t, leg, roots)
			if !leg.RootsInOwnBase {
				refusesEmptyPool(t, leg)
			}
		})
	}
}

// keepsGuard drives leg with roots at a fresh loopback origin: a guarded leg must
// refuse it with the guard's refusal and open no connection, and an unguarded leg
// must dial it.
func keepsGuard(t *testing.T, leg harness.Leg, roots *x509.CertPool) {
	t.Helper()
	blocked := harness.NewBlocked(t)
	err := leg.Drive(harness.Call{T: t, Target: blocked.Target, Roots: roots})
	if leg.Unguarded {
		blocked.Dialled()
		if blocked.Connections() == 0 {
			t.Fatalf("stack: the leg, built without the guard, never dialled %s (it returned %v)",
				blocked.Host, err)
		}
		return
	}
	RequireGuardRefusal(t, err, blocked, guardReason)
}

// refusesEmptyPool drives leg with a pool that holds no certificate at a fresh
// loopback origin: the leg must refuse with trust.ErrEmptyPool and open no connection.
func refusesEmptyPool(t *testing.T, leg harness.Leg) {
	t.Helper()
	blocked := harness.NewBlocked(t)
	err := leg.Drive(harness.Call{T: t, Target: blocked.Target, Roots: x509.NewCertPool()})
	if !errors.Is(err, trust.ErrEmptyPool) {
		t.Fatalf("stack: with an empty pool, err = %v, want %v", err, trust.ErrEmptyPool)
	}
	if n := blocked.Connections(); n != 0 {
		t.Fatalf("stack: with an empty pool the leg opened %d connections to %s, want none", n, blocked.Host)
	}
}
