package helpers_test

// Structural guard for the library adoption in two helpers. The adoption keeps
// every output byte for byte, so the shared-vector tests (thumbprint-vectors.json,
// verify_test.go and the multisig vectors) are the behavioral check. This file
// checks the source: each site below uses the vetted library and keeps no
// hand-written copy of what the library does, so it fails if a hand-rolled
// canonical JWK or RFC 8941 parser comes back.
//
// Scope (ONLY these two sites):
//  1. thumbprint.go       — hand-rolled fmt.Sprintf canonical-JWK + sha256.Sum256
//                           -> go-jose JSONWebKey.Thumbprint(crypto.SHA256)
//  2. siginput.go         — hand-rolled RFC 8941 parser cluster
//                           (parseSignatureInput/parseComponentList/splitParams/
//                            parseSignatureField)
//                           -> dunglas/httpsfv UnmarshalDictionary
//
// DELIBERATELY OUT OF SCOPE — the retained hand-built signature BASE builder in
// sigbase.go (buildSignatureBase/renderComponent/renderParamsTail/
// reconstructTargetURI) and sign.go: the base is the cross-language byte contract the
// corpora pin (injectable clock, pluggable Signer), not a reinvented crypto
// primitive. This guard MUST NOT flag those sites, and it does not read them.

import (
	"os"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/guardscan"
)

// readHelperSource returns the source of a helper file in this package
// directory. The guard reads source text on purpose: the disease it pins is a
// source-level construction choice with no runtime-observable footprint.
func readHelperSource(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

// TestLibraryAdoptionGuard_ThumbprintUsesGoJose pins that thumbprint.go no
// longer hand-builds the canonical JWK string and hashes it directly, and
// instead computes the RFC 7638 thumbprint via go-jose.
func TestLibraryAdoptionGuard_ThumbprintUsesGoJose(t *testing.T) {
	assertSite(t, guardscan.Site{
		File: "thumbprint.go",
		Forbidden: []string{
			`fmt.Sprintf(` + "`" + `{"crv":"Ed25519","kty":"OKP","x":%q}` + "`", // hand-built canonical JWK
			"sha256.Sum256([]byte(canonical))",                                  // hand-rolled hash over it
		},
		Required: []string{
			"go-jose/go-jose/v4", // go-jose import
			".Thumbprint(",       // JSONWebKey.Thumbprint(crypto.SHA256)
		},
	})
}

// TestLibraryAdoptionGuard_KeyResolverUsesGoJoseJWKS moved to sdk/go/resolvers
// with the well-known key/endpoint resolvers (the fetching I/O layer, extracted
// from helpers per the L1/L2 SSRF-hardening split). It pins the same go-jose
// JWKS-decode adoption, now against wellknownkeyresolver.go + endpointresolver.go.
// See sdk/go/resolvers/library_adoption_guard_test.go.

// TestLibraryAdoptionGuard_VerifyUsesHTTPSFVParser pins that siginput.go, the parser of the
// signature headers verify.go reads, no longer
// hand-rolls the RFC 8941 structured-field parser cluster and instead parses the
// Signature-Input / Signature dictionaries via dunglas/httpsfv.
//
// It deliberately does NOT touch sigbase.go's retained signature-BASE builder:
// buildSignatureBase and its helpers stay hand-built: they are the byte contract the corpora pin.
func TestLibraryAdoptionGuard_VerifyUsesHTTPSFVParser(t *testing.T) {
	assertSite(t, guardscan.Site{
		File: "siginput.go",
		Forbidden: []string{
			"func parseSignatureInput(",
			"func parseComponentList(",
			"func splitParams(",
			"func parseSignatureField(",
		},
		Required: []string{
			"dunglas/httpsfv",             // httpsfv import
			"httpsfv.UnmarshalDictionary", // RFC 8941 parser entrypoint
		},
	})
}

func assertSite(t *testing.T, site guardscan.Site) {
	t.Helper()
	for _, v := range site.Violations(readHelperSource(t, site.File)) {
		t.Error(v)
	}
}
