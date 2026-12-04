package helpers

// The offer-acceptance rows of the golden-vector emitter, in a file of their own so that
// gen_vectors_test.go stays under its length entry.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/canonicalsign"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// buildAcceptanceVectors signs a fixed set of offer acceptances with the REAL Go
// SignOfferAcceptance, seeded 0102..1f20 (shared with the app fixture). Records
// canonical bytes + signature hex + std-base64 pubkey.
//
// The specs cover each field the canonical form may omit, one per vector. Go omits
// them structurally (EmitUnpopulated=false); the Python and TS faces hand-build the
// object and have to drop empty members themselves, so an omission they miss shows
// up here as a byte mismatch and nowhere else.
func buildAcceptanceVectors(t *testing.T) []vectorio.OfferAcceptanceRow {
	t.Helper()
	priv, pub := harness.KeyFromSeed(t, acceptanceSeedHex).Pair()
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	// An empty requester id or domain is no longer a signable acceptance: those
	// cases moved to buildRefusedAcceptanceVectors, which every SDK must refuse.
	specs := []vectorio.OfferAcceptanceRow{
		{
			Name: "all_present", OfferSig: "ex-offer-sig-hex", RequesterID: "agent-1",
			RequesterDomain: "agent.example.com", IdempotencyKey: "idem-1",
		},
		// The one field the canonical form can still omit.
		// TransactionRequest.idempotency_key carries min_len:1 so the wire rejects
		// an empty one, but these accessors are the layer below that check and must
		// still agree on the bytes. The hand-built Python/TS payloads enumerate the
		// keys instead of inheriting EmitUnpopulated=false, so without this vector
		// the omission guard can be dropped in either language with every gate
		// still green.
		{
			Name: "empty_idempotency_key", OfferSig: "sig4deadbeef", RequesterID: "agent-4",
			RequesterDomain: "agent.example.com",
		},
	}
	for i := range specs {
		s := &specs[i]
		offer, requester := s.OfferInput()
		canon, err := CanonicalAcceptanceBytes(offer, requester, s.IdempotencyKey)
		if err != nil {
			t.Fatalf("%s: canonical: %v", s.Name, err)
		}
		sigHex, err := SignOfferAcceptance(priv, offer, requester, s.IdempotencyKey)
		if err != nil {
			t.Fatalf("%s: sign: %v", s.Name, err)
		}
		// Self-check: the oracle verifies its own signature.
		if err := VerifyOfferAcceptance(offer, requester, s.IdempotencyKey, sigHex, pub); err != nil {
			t.Fatalf("%s: oracle rejected its own acceptance signature: %v", s.Name, err)
		}
		s.CanonicalJCS, s.SignatureHex, s.PubkeyB64, s.SeedHex = string(canon), sigHex, pubB64, acceptanceSeedHex
	}
	return specs
}

// buildRefusedAcceptanceVectors records one acceptance per requester field left
// empty, and checks the Go oracle refuses each with ErrAcceptanceRequesterEmpty at
// all three entry points. The recorded bytes are rendered and signed BELOW the
// refusal (canonicalsign.Render and a raw Ed25519 signature), so a port can prove
// its verifier refuses them although the signature over them verifies.
func buildRefusedAcceptanceVectors(t *testing.T) []vectorio.OfferAcceptanceRow {
	t.Helper()
	priv, pub := harness.KeyFromSeed(t, acceptanceSeedHex).Pair()
	specs := []vectorio.OfferAcceptanceRow{
		{
			Name: "empty_requester_id", Empty: "requester_id", OfferSig: "sig3deadbeef",
			RequesterDomain: "agent.example.com", IdempotencyKey: "idem-3",
		},
		{
			Name: "empty_requester_domain", Empty: "requester_domain", OfferSig: "sig2deadbeef",
			RequesterID: "agent-2", IdempotencyKey: "idem-2",
		},
	}
	for i := range specs {
		v := &specs[i]
		offer, requester := v.OfferInput()
		unchecked, err := canonicalsign.Render(&forav1.AgentAcceptancePayload{
			OfferSig: v.OfferSig, RequesterId: v.RequesterID,
			RequesterDomain: v.RequesterDomain, IdempotencyKey: v.IdempotencyKey,
		})
		if err != nil {
			t.Fatalf("%s: unchecked render: %v", v.Name, err)
		}
		sig := ed25519.Sign(priv, unchecked)
		if _, err := CanonicalAcceptanceBytes(
			offer,
			requester,
			v.IdempotencyKey,
		); !errors.Is(
			err,
			ErrAcceptanceRequesterEmpty,
		) {
			t.Fatalf("%s: CanonicalAcceptanceBytes = %v, want ErrAcceptanceRequesterEmpty", v.Name, err)
		}
		if _, err := SignOfferAcceptance(
			priv,
			offer,
			requester,
			v.IdempotencyKey,
		); !errors.Is(
			err,
			ErrAcceptanceRequesterEmpty,
		) {
			t.Fatalf("%s: SignOfferAcceptance = %v, want ErrAcceptanceRequesterEmpty", v.Name, err)
		}
		if err := VerifyOfferAcceptance(
			offer,
			requester,
			v.IdempotencyKey,
			hex.EncodeToString(sig),
			pub,
		); !errors.Is(
			err,
			ErrAcceptanceRequesterEmpty,
		) {
			t.Fatalf("%s: VerifyOfferAcceptance = %v, want ErrAcceptanceRequesterEmpty", v.Name, err)
		}
		v.CanonicalJCS = string(unchecked)
		v.SignatureHex = hex.EncodeToString(sig)
		v.PubkeyB64 = base64.StdEncoding.EncodeToString(pub)
		v.SeedHex = acceptanceSeedHex
	}
	return specs
}
