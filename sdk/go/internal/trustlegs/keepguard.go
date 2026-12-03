package trustlegs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/loopback"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
)

// guardRefusal is what every refusal of the SDK's SSRF guard names, at the dial
// (resolvers.SSRFGuard) and at the scheme check over it (resolvers.NewGuardedTransport).
const guardRefusal = "SSRF guard"

// KeepGuard checks that the trust parameter sits under the SSRF guard, never in its
// place. It runs one subtest per leg, each against a fresh TLS server on 127.0.0.1
// that counts the connections it accepts (loopback.Origin), with the trust parameter
// set to a pool that holds one self-signed certificate the server does not present.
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
	origin, target := serveTLS(t)
	err := leg.Drive(Call{T: t, Target: target, Roots: roots})
	accepted := origin.Accepted()
	if leg.Unguarded {
		if accepted == 0 {
			t.Fatalf("trustlegs: the leg, built without the guard, never dialled %s (it returned %v)",
				target.Host, err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), guardRefusal) {
		t.Fatalf("trustlegs: err = %v, want the %s's refusal of %s", err, guardRefusal, target.Host)
	}
	if accepted != 0 {
		t.Fatalf("trustlegs: the leg opened %d connections to %s, want none", accepted, target.Host)
	}
}

// refusesEmptyPool drives leg with a pool that holds no certificate at a fresh
// loopback origin: the leg must refuse with trust.ErrEmptyPool and open no connection.
func refusesEmptyPool(t *testing.T, leg Leg) {
	t.Helper()
	origin, target := serveTLS(t)
	err := leg.Drive(Call{T: t, Target: target, Roots: x509.NewCertPool()})
	if !errors.Is(err, trust.ErrEmptyPool) {
		t.Fatalf("trustlegs: with an empty pool, err = %v, want %v", err, trust.ErrEmptyPool)
	}
	if accepted := origin.Accepted(); accepted != 0 {
		t.Fatalf("trustlegs: with an empty pool the leg opened %d connections to %s, want none",
			accepted, target.Host)
	}
}

// serveTLS starts a loopback.Origin over TLS, closes it when the test ends, and
// returns it with the Target it is: its URL and host, and its own certificate as its
// RootCAs.
func serveTLS(t testing.TB) (*loopback.Origin, Target) {
	t.Helper()
	origin := loopback.Start(loopback.Options{TLS: &tls.Config{MinVersion: tls.VersionTLS12}})
	t.Cleanup(origin.Close)
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	return origin, Target{URL: origin.URL, Host: origin.Listener.Addr().String(), RootCAs: roots}
}

// UnpresentedRoots returns a pool that holds one freshly generated self-signed CA
// certificate, whose key is discarded, so no server presents it or a certificate it
// signed: a trust parameter that is set and not empty, and that no server satisfies.
func UnpresentedRoots(t testing.TB) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("trustlegs: generate the root's key: %v", err)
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
		t.Fatalf("trustlegs: self-sign the root: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("trustlegs: parse the root: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return roots
}
