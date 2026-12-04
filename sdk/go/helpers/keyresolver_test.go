package helpers_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

func TestStaticKeyResolver(t *testing.T) {
	_, pub := harness.Key(t, "helpers/TestStaticKeyResolver/1").Pair()
	r := helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{"a.v1": pub})
	got, err := r.Resolve(context.Background(), "a.v1")
	if err != nil || !got.Equal(pub) {
		t.Fatalf("resolve hit: %v", err)
	}
	if _, err := r.Resolve(context.Background(), "missing"); !errors.Is(err, helpers.ErrUnknownKey) {
		t.Errorf("miss err = %v, want ErrUnknownKey", err)
	}
	_, pub2 := harness.Key(t, "helpers/TestStaticKeyResolver/2").Pair()
	r.Put("b.v1", pub2)
	if got, _ := r.Resolve(context.Background(), "b.v1"); !got.Equal(pub2) {
		t.Error("Put then resolve failed")
	}
}

func TestVerifyRequestResolved_endToEnd(t *testing.T) {
	signer, pub, _ := mustSigner(t, "ex.v1")
	body := []byte(`{"x":1}`)
	req, _ := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		"https://e.example/fora.v1.S/M",
		strings.NewReader(string(body)),
	)
	if err := helpers.SignRequest(
		context.Background(),
		req,
		body,
		signer,
		helpers.SignOptions{SignatureAgent: tAgent, Created: tCreated, Expires: tExpires},
	); err != nil {
		t.Fatal(err)
	}

	resolver := helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{"ex.v1": pub})
	vr, err := helpers.VerifyRequestResolved(
		context.Background(),
		req,
		body,
		resolver,
		helpers.VerifyOptions{Now: tNow},
	)
	if err != nil {
		t.Fatalf("VerifyRequestResolved: %v", err)
	}
	if vr.KeyID != "ex.v1" {
		t.Errorf("keyid = %q", vr.KeyID)
	}

	// Unknown signing key → resolver miss surfaces.
	empty := helpers.NewStaticKeyResolver(nil)
	if _, err := helpers.VerifyRequestResolved(
		context.Background(),
		req,
		body,
		empty,
		helpers.VerifyOptions{Now: tNow},
	); !errors.Is(
		err,
		helpers.ErrUnknownKey,
	) {
		t.Errorf("unknown key err = %v, want ErrUnknownKey", err)
	}
}
