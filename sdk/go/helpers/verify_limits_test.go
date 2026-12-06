package helpers_test

// The limits a request verifier holds whatever its options say: the signature lifetime,
// the hop budget and the future skew. An option can only tighten one; a value that
// would relax it, or that sets nothing, means the limit itself.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// windowed is a request signed by hand over a window of lifetime seconds that starts at
// created, with the key that verifies it.
func windowed(t *testing.T, created, lifetime int64) (*http.Request, []byte, helpers.KeyResolver) {
	t.Helper()
	signer, pub, _ := mustSigner(t, harness.AgentKeyID)
	body := []byte("x")
	req := profileRequest(t, body, `sig1="https://agent.example"`)
	rawSign(t, req, signer, func(r *helpers.RawSignature) { r.Created, r.Expires = created, created+lifetime })
	return req, body, helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{harness.AgentKeyID: pub})
}

func TestVerifyLimits_signatureLifetime(t *testing.T) {
	day := int64(helpers.MaxAcceptedSignatureLifetime / time.Second)
	for _, tc := range []struct {
		name     string
		lifetime int64
		maxAge   time.Duration
		want     error
	}{
		{"a day, the ceiling, is accepted", day, 0, nil},
		{"a second over the ceiling is refused", day + 1, 0, helpers.ErrSignatureLifetimeTooLong},
		{"ten years is refused", 10 * 365 * 86400, 0, helpers.ErrSignatureLifetimeTooLong},
		{"a negative maximum means the ceiling", day + 1, -time.Second, helpers.ErrSignatureLifetimeTooLong},
		{"a maximum above the ceiling means the ceiling", day + 1, 48 * time.Hour, helpers.ErrSignatureLifetimeTooLong},
		{"a maximum above the ceiling still accepts the ceiling", day, 48 * time.Hour, nil},
		{"a lower maximum tightens", 301, 5 * time.Minute, helpers.ErrSignatureLifetimeTooLong},
		{"a window equal to the maximum is accepted", 300, 5 * time.Minute, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, body, keys := windowed(t, tCreated, tc.lifetime)
			now := time.Unix(tCreated+1, 0)
			_, err := helpers.VerifyRequestResolved(context.Background(), req, body, keys,
				helpers.VerifyOptions{Now: now, MaxSignatureAge: tc.maxAge})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// A window of thousands of years is refused.
func TestVerifyLimits_aWindowOfThousandsOfYearsIsRefused(t *testing.T) {
	const widest = 99_999_999_999
	req, body, keys := windowed(t, 1, widest-1)
	_, err := helpers.VerifyRequestResolved(context.Background(), req, body, keys, helpers.VerifyOptions{Now: tNow})
	if !errors.Is(err, helpers.ErrSignatureLifetimeTooLong) {
		t.Fatalf("err = %v, want ErrSignatureLifetimeTooLong", err)
	}
}

func TestVerifyLimits_futureSkew(t *testing.T) {
	for _, tc := range []struct {
		name string
		skew time.Duration
		lead int64
		want error
	}{
		{"zero means the 300 s limit", 0, 300, nil},
		{"zero refuses past the limit", 0, 301, helpers.ErrFutureCreated},
		{"a negative skew means the limit", -time.Hour, 301, helpers.ErrFutureCreated},
		{"a skew above the limit means the limit", time.Hour, 301, helpers.ErrFutureCreated},
		{"a lower skew tightens", 10 * time.Second, 11, helpers.ErrFutureCreated},
		{"a lower skew accepts its own bound", 10 * time.Second, 10, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, body, keys := windowed(t, tCreated, 300)
			now := time.Unix(tCreated-tc.lead, 0)
			_, err := helpers.VerifyRequestResolved(context.Background(), req, body, keys,
				helpers.VerifyOptions{Now: now, MaxFutureSkew: tc.skew})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerifyLimits_hopBudget(t *testing.T) {
	hops := make([]hop, 0, helpers.DefaultMaxSignatures+1)
	for i := range helpers.DefaultMaxSignatures + 1 {
		hops = append(hops, newHop(t, "hop"+string(rune('a'+i))+".v1", "https://hop"+string(rune('a'+i))+".example"))
	}
	for _, tc := range []struct {
		name    string
		signers int
		budget  int
		want    error
	}{
		{"no budget accepts the default count", helpers.DefaultMaxSignatures, 0, nil},
		{"no budget refuses one more", helpers.DefaultMaxSignatures + 1, 0, helpers.ErrTooManyHops},
		{"a negative budget means the default", helpers.DefaultMaxSignatures + 1, -1, helpers.ErrTooManyHops},
		{"a published budget above the default is honoured", helpers.DefaultMaxSignatures + 1, 20, nil},
		{"a lower budget tightens", 3, 2, helpers.ErrTooManyHops},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(`{"q":1}`)
			req := profileRequest(t, body, "")
			signHops(t, req, body, false, hops[:tc.signers]...)
			_, err := verifyAll(t, req, body, resolverFor(hops[:tc.signers]...), tc.budget)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// A zero clock is the wall clock, so a signature whose window ended is expired.
func TestVerifyLimits_aZeroClockIsTheWallClock(t *testing.T) {
	req, body, keys := windowed(t, tCreated, 300)
	_, err := helpers.VerifyRequestResolved(context.Background(), req, body, keys, helpers.VerifyOptions{})
	if !errors.Is(err, helpers.ErrExpired) {
		t.Fatalf("err = %v, want ErrExpired", err)
	}
}
