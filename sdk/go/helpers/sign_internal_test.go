package helpers

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

func newSignedReq(t *testing.T, body []byte) (*http.Request, ed25519.PublicKey, sigParams) {
	t.Helper()
	agent := harness.Key(t, "agent")
	signer, err := NewEd25519Signer(harness.AgentKeyID, agent.Private)
	if err != nil {
		t.Fatal(err)
	}
	pub := agent.Public
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		"https://broker.example/fora.v1.BrokerService/Resolve",
		strings.NewReader(string(body)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignRequest(context.Background(), req, body, signer,
		SignOptions{Created: 1700000000, Expires: 1700000300, SignatureAgent: "https://agent.example"}); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	params := sigParams{
		Label: "sig1", Covered: coveredFor("sig1"), KeyID: harness.AgentKeyID,
		Alg: AlgEd25519, Created: 1700000000, Expires: 1700000300, Tag: WBATag,
	}
	return req, pub, params
}

func TestSignRequest_producesVerifiableSignature(t *testing.T) {
	body := []byte(`{"uri":"https://site.example/a"}`)
	req, pub, params := newSignedReq(t, body)

	if got := req.Header.Get("Content-Digest"); got != ContentDigest(body) {
		t.Errorf("Content-Digest = %q, want %q", got, ContentDigest(body))
	}
	si := req.Header.Get("Signature-Input")
	if !strings.HasPrefix(si, "sig1=(") || !strings.Contains(si, `keyid="`+harness.AgentKeyID+`"`) ||
		!strings.Contains(si, `alg="ed25519"`) || !strings.Contains(si, "created=1700000000") ||
		!strings.Contains(si, "expires=1700000300") {
		t.Errorf("Signature-Input malformed: %q", si)
	}

	sigHdr := req.Header.Get("Signature")
	b64 := strings.TrimSuffix(strings.TrimPrefix(sigHdr, "sig1=:"), ":")
	sig, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	base, err := buildSignatureBase(req, params)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, []byte(base), sig) {
		t.Error("signature does not verify against the signed base")
	}
}

func TestSignRequest_bindsAuthorizationAbsence(t *testing.T) {
	req, _, _ := newSignedReq(t, []byte("x"))
	if _, ok := req.Header["Authorization"]; !ok {
		t.Error("Authorization should be set (empty) to bind its absence")
	}
	// What the signer committed to, read off the emitted header, not recomputed.
	if si := req.Header.Get("Signature-Input"); !strings.Contains(si, `"authorization"`) {
		t.Errorf("authorization must be in the emitted covered set: %q", si)
	}
}

func TestSignRequest_tamperedMethodBreaksSignature(t *testing.T) {
	body := []byte("x")
	req, pub, params := newSignedReq(t, body)
	req.Method = http.MethodGet // tamper after signing
	sigHdr := req.Header.Get("Signature")
	b64 := strings.TrimSuffix(strings.TrimPrefix(sigHdr, "sig1=:"), ":")
	sig, _ := base64.StdEncoding.DecodeString(b64)
	base, _ := buildSignatureBase(req, params)
	if ed25519.Verify(pub, []byte(base), sig) {
		t.Error("signature must not verify after the method is tampered")
	}
}

func TestNewEd25519Signer_validation(t *testing.T) {
	priv, _ := harness.Key(t, "helpers/TestNewEd25519Signer_validation/1").Pair()
	if _, err := NewEd25519Signer("", priv); err == nil {
		t.Error("empty keyID should error")
	}
	if _, err := NewEd25519Signer("k", priv[:10]); err == nil {
		t.Error("short key should error")
	}
	if _, err := NewEd25519SignerFromSeed("k", make([]byte, 10)); err == nil {
		t.Error("short seed should error")
	}
	s, err := NewEd25519SignerFromSeed("k", make([]byte, ed25519.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	if s.KeyID() != "k" || s.Algorithm() != AlgEd25519 {
		t.Errorf("signer metadata wrong: %q %q", s.KeyID(), s.Algorithm())
	}
}
