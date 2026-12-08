package helpers

// The replay of the committed delegation chain cases.

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// input is the VerifyDelegation input the case declares: its token, audience, holder,
// clock and trusted issuers.
func (c chainCase) input(t *testing.T) DelegationInput {
	t.Helper()
	in := DelegationInput{Token: []byte(c.Token), Audience: c.Audience, Holder: c.Holder}
	in.Now = c.now(t)
	for _, tr := range c.Trusted {
		in.TrustedIssuers = append(in.TrustedIssuers, tr.issuer(t))
	}
	return in
}

// now is the instant the case verifies at.
func (c chainCase) now(t *testing.T) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, c.Now)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// issuer is the trusted issuer the case row declares.
func (tr chainTrust) issuer(t *testing.T) TrustedIssuer {
	t.Helper()
	x, err := base64.RawURLEncoding.DecodeString(tr.KeyX)
	if err != nil {
		t.Fatal(err)
	}
	return TrustedIssuer{Identity: tr.Identity, Key: ed25519.PublicKey(x)}
}

// TestDelegationChainsReplay drives the committed file through VerifyDelegation
// and compares with the declared outcome of every case.
func TestDelegationChainsReplay(t *testing.T) {
	var doc chainFile
	err := vectorio.Load(delegationChainsPath, &doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) == 0 {
		t.Fatal("no cases")
	}
	var passed, refused int
	for _, c := range doc.Cases {
		if c.Expect.Valid {
			passed++
		} else {
			refused++
		}
		t.Run(c.Name, c.replay)
	}
	if passed == 0 || refused == 0 {
		t.Fatalf("cases must carry both outcomes; got %d/%d", passed, refused)
	}
}

// replay verifies the case's token and compares with the declared outcome.
func (c chainCase) replay(t *testing.T) {
	got, err := VerifyDelegation(c.input(t))
	if !c.Expect.Valid {
		c.Expect.requireRefusal(t, got, err)
		return
	}
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if got.RootIssuer != c.Expect.RootIssuer || got.Holder != c.Expect.Holder || got.Depth != c.Expect.Depth ||
		strings.Join(got.Scopes, " ") != strings.Join(c.Expect.Scopes, " ") ||
		got.ExpiresAt.UTC().Format(time.RFC3339) != c.Expect.ExpiresAt {
		t.Fatalf("result %+v does not match the declared outcome %+v", got, c.Expect)
	}
}

func (e chainExpect) requireRefusal(t *testing.T, got *VerifiedDelegation, err error) {
	t.Helper()
	var de *DelegationError
	if !errors.As(err, &de) {
		t.Fatalf("expected refusal %s, got %v (%+v)", e.Failure, err, got)
	}
	if string(de.Failure) != e.Failure {
		t.Fatalf("expected failure %s, got %s: %v", e.Failure, de.Failure, err)
	}
	if de.Token != e.Token {
		t.Fatalf("expected the refusal on token %d, got token %d: %v", e.Token, de.Token, err)
	}
}
