package harness

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
)

// guardRefusal is what every refusal of the SDK's SSRF guard names, at the dial
// (resolvers.SSRFGuard) and at the scheme check over it (resolvers.NewGuardedTransport).
const guardRefusal = "SSRF guard"

// KeepGuard checks that the trust parameter sits under the SSRF guard, never in its
// place. It runs one subtest per leg, each against a Blocked address, with the trust
// parameter set to a pool that holds one self-signed certificate the server does not
// present.
//
// The parameter replaces the roots a leg trusts and nothing else. So a guarded leg
// must still refuse the loopback target with the guard's own refusal, an error naming
// the "SSRF guard", and the server must accept no connection. The peer suite cannot
// show this: its peer has an address the guard passes, so a leg that dropped the guard
// when the parameter is set would still reach it. A leg built without the guard by
// design (Leg.Unguarded) dials loopback, so for it the subtest checks that it accepted
// the pool and opened a connection. That is also the check that the server counts the
// connections it is sent.
//
// The subtest then sets the trust parameter to a pool that holds no certificate. The
// leg must refuse with trust.ErrEmptyPool and open no connection, guarded or not: an
// empty pool is never read as the system pool. A leg whose roots sit in its own base
// (Leg.RootsInOwnBase) takes no trust parameter, so it is not driven that way. This
// case needs no peer, so the peer suite does not repeat it.
func KeepGuard(t *testing.T, legs []Leg) {
	t.Helper()
	roots := UnpresentedRoots(t)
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
func keepsGuard(t *testing.T, leg Leg, roots *x509.CertPool) {
	t.Helper()
	blocked := NewBlocked(t)
	err := leg.Drive(Call{T: t, Target: blocked.Target, Roots: roots})
	if leg.Unguarded {
		blocked.Dialled()
		if blocked.Connections() == 0 {
			t.Fatalf("harness: the leg, built without the guard, never dialled %s (it returned %v)",
				blocked.Host, err)
		}
		return
	}
	RequireGuardRefusal(t, err, blocked)
}

// refusesEmptyPool drives leg with a pool that holds no certificate at a fresh
// loopback origin: the leg must refuse with trust.ErrEmptyPool and open no connection.
func refusesEmptyPool(t *testing.T, leg Leg) {
	t.Helper()
	blocked := NewBlocked(t)
	err := leg.Drive(Call{T: t, Target: blocked.Target, Roots: x509.NewCertPool()})
	if !errors.Is(err, trust.ErrEmptyPool) {
		t.Fatalf("harness: with an empty pool, err = %v, want %v", err, trust.ErrEmptyPool)
	}
	if n := blocked.Connections(); n != 0 {
		t.Fatalf("harness: with an empty pool the leg opened %d connections to %s, want none", n, blocked.Host)
	}
}

// UnpresentedRoots returns a pool that holds one freshly generated self-signed CA
// certificate, whose key is discarded, so no server presents it or a certificate it
// signed: a trust parameter that is set and not empty, and that no server satisfies.
func UnpresentedRoots(t testing.TB) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("harness: generate the root's key: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "FORA SDK test root, no server presents it"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("harness: self-sign the root: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("harness: parse the root: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return roots
}
