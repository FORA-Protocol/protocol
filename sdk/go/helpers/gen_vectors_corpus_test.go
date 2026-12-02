package helpers

// The test that emits the PoP, request-signing, acceptance, offer-verify and
// wire-canonical corpora and fails when a committed file drifts from it. It is alone in
// this file so that the file holding the builders it calls declares no test, and the
// case tables beside it may share them (ADR-003 rule 5).

import (
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/corpusrow"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// TestGenerateVectors renders the PoP, request-signing, acceptance,
// offer-verify and wire-canonical corpora and requires each committed file to match. A
// mismatch leaves the rendering beside the corpus as a .got file (vectorio.Check), which
// scripts/vectors.sh moves into place.
func TestGenerateVectors(t *testing.T) {
	popVectors := buildPopVectors(t)

	signRequestVectors := buildSignRequestVectors(t)
	for _, v := range signRequestVectors {
		verifySignRequestVector(t, v)
	}
	verifyRequestNegVectors := buildVerifyRequestNegVectors(t)
	for _, v := range verifyRequestNegVectors {
		verifyNegVectorOutcome(t, v)
	}
	verifyRequestAcceptVectors := buildVerifyRequestAcceptVectors(t)
	for _, v := range verifyRequestAcceptVectors {
		verifyNegVectorOutcome(t, v)
	}
	acceptanceVectors := buildAcceptanceVectors(t)
	refusedAcceptanceVectors := buildRefusedAcceptanceVectors(t)
	offerVerifyVectors := buildOfferVerifyVectors(t)
	wireCanonicalVectors := buildWireCanonicalVectors(t)

	popPath := filepath.Join("testdata", corpusrow.PopFile)
	signRequestPath := filepath.Join("testdata", "sign-request-vectors.json")
	verifyNegPath := filepath.Join("testdata", "verify-request-neg-vectors.json")
	verifyAcceptPath := filepath.Join("testdata", "verify-request-accept-vectors.json")
	acceptancePath := filepath.Join("testdata", "acceptance-vectors.json")
	offerVerifyPath := filepath.Join("testdata", "offer-verify-vectors.json")
	wireCanonicalPath := filepath.Join("testdata", "wire-canonical-vectors.json")

	// The sign-request + acceptance parity suites read a {"vectors": [...]} object
	// (the thumbprint-vectors.json shape), not a bare array like signedurl/pop. The
	// acceptance + offer-verify docs additionally carry a canonicalization marker
	// ("jcs") so a reader cannot confuse them with the old proto-binary form.
	signRequestDoc := map[string]any{"vectors": signRequestVectors}
	verifyNegDoc := map[string]any{"vectors": verifyRequestNegVectors}
	verifyAcceptDoc := map[string]any{"vectors": verifyRequestAcceptVectors}
	acceptanceDoc := map[string]any{
		"canonicalization": "jcs",
		"vectors":          acceptanceVectors,
		"refused":          refusedAcceptanceVectors,
	}
	offerVerifyDocValue := offerVerifyDoc{Canonicalization: "jcs", Vectors: offerVerifyVectors}
	wireCanonicalDoc := map[string]any{"canonicalization": "jcs", "vectors": wireCanonicalVectors}

	vectorio.Require(t, popPath, popVectors)
	vectorio.Require(t, signRequestPath, signRequestDoc)
	vectorio.Require(t, verifyNegPath, verifyNegDoc)
	vectorio.Require(t, verifyAcceptPath, verifyAcceptDoc)
	vectorio.Require(t, acceptancePath, acceptanceDoc)
	vectorio.Require(t, offerVerifyPath, offerVerifyDocValue)
	vectorio.Require(t, wireCanonicalPath, wireCanonicalDoc)
}
