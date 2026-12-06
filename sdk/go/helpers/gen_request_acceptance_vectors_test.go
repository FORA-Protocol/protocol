package helpers

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/canonicalsign"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

func TestGenerateRequestAcceptanceVectors(t *testing.T) {
	priv, pub := harness.KeyFromSeed(t, acceptanceSeedHex).Pair()
	specs := []vectorio.RequestAcceptanceRow{
		{
			Name: "mixed_exchange_order",
			Items: []vectorio.RequestAcceptanceItem{
				{OfferSig: "sig-a", Exchange: "one.example"},
				{OfferSig: "sig-b", Exchange: "two.example"},
				{OfferSig: "sig-c", Exchange: "one.example"},
			},
			RequesterID: "agent-1", RequesterDomain: "agent.example", IdempotencyKey: "idem-1",
		},
		// The one field the canonical form can still omit; see the offer
		// acceptance's empty_idempotency_key vector.
		{
			Name:        "empty_idempotency_key",
			Items:       []vectorio.RequestAcceptanceItem{{OfferSig: "sig-y", Exchange: "one.example"}},
			RequesterID: "agent-3", RequesterDomain: "agent.example",
		},
	}
	for i := range specs {
		v := &specs[i]
		req := v.RequestInput()
		acceptance, err := SignRequestAcceptance(priv, req)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		canonical, err := CanonicalRequestAcceptanceBytes(acceptance.GetPayload())
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		v.Outcome = vectorio.Accepted
		v.CanonicalJCS = string(canonical)
		v.SignatureHex = acceptance.GetSignature()
		v.PubkeyB64 = base64.StdEncoding.EncodeToString(pub)
		v.SeedHex = acceptanceSeedHex
	}
	doc := map[string]any{
		"canonicalization": "jcs",
		"vectors":          specs,
		"refused":          buildRefusedRequestAcceptanceVectors(t, priv),
	}
	path := filepath.Join("testdata", "request-acceptance-vectors.json")
	vectorio.Require(t, path, doc)
}

// buildRefusedRequestAcceptanceVectors records request acceptances whose payload names an
// empty requester. As for the offer acceptance, every SDK must refuse them at the
// canonical-bytes function, the signer and the verifier. CanonicalJCS and SignatureHex
// are rendered and signed below the refusal, so the verifier's refusal is proven against
// a signature that verifies over those bytes.
func buildRefusedRequestAcceptanceVectors(t *testing.T, priv ed25519.PrivateKey) []vectorio.RequestAcceptanceRow {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	specs := []vectorio.RequestAcceptanceRow{
		{
			Name: "empty_requester_id", Empty: "requester_id",
			Items:           []vectorio.RequestAcceptanceItem{{OfferSig: "sig-x", Exchange: "one.example"}},
			RequesterDomain: "agent.example", IdempotencyKey: "idem-4",
		},
		{
			Name: "empty_requester_domain", Empty: "requester_domain",
			Items:       []vectorio.RequestAcceptanceItem{{OfferSig: "sig-z", Exchange: "one.example"}},
			RequesterID: "agent-2", IdempotencyKey: "idem-2",
		},
	}
	for i := range specs {
		v := &specs[i]
		req := v.RequestInput()
		payload := v.Payload()
		unchecked, err := canonicalsign.Render(payload)
		if err != nil {
			t.Fatalf("%s: unchecked render: %v", v.Name, err)
		}
		sig := ed25519.Sign(priv, unchecked)
		_, refusal := CanonicalRequestAcceptanceBytes(payload)
		_, signRefusal := SignRequestAcceptance(priv, req)
		acceptance := &forav1.AgentRequestAcceptance{
			Payload: payload, Signature: hex.EncodeToString(sig), SignatureAlgorithm: AcceptanceSignatureAlgorithm,
		}
		_, verifyRefusal := VerifyRequestAcceptance(req, acceptance, pub)
		for face, err := range map[string]error{
			"CanonicalRequestAcceptanceBytes": refusal, "SignRequestAcceptance": signRefusal,
			"VerifyRequestAcceptance": verifyRefusal,
		} {
			if !errors.Is(err, ErrAcceptanceRequesterEmpty) || RefusalReason(err) != RefusalReason(refusal) {
				t.Fatalf("%s: %s = %v, want ErrAcceptanceRequesterEmpty with the token %q",
					v.Name, face, err, RefusalReason(refusal))
			}
		}
		v.Outcome = vectorio.Outcome(RefusalReason(refusal))
		v.CanonicalJCS = string(unchecked)
		v.SignatureHex = hex.EncodeToString(sig)
		v.PubkeyB64 = base64.StdEncoding.EncodeToString(pub)
		v.SeedHex = acceptanceSeedHex
	}
	return specs
}
