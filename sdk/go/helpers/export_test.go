package helpers

import (
	"context"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/canonicalsign"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// RefusingSchemaLoaderForTest exposes the SSRF backstop to the package's external
// test binary. It is declared in a _test.go file, so it is not part of the shipped
// surface and never reaches the API-parity gate — the loader is an implementation
// detail that only a test needs to reach past the scan to exercise.
func RefusingSchemaLoaderForTest() jsonschema.URLLoader { return refusingSchemaLoader{} }

// MaxRequestAcceptanceItemsForTest exposes the canonicalization item cap so the
// external test binary can pin it to the wire rule on
// AgentRequestAcceptancePayload.items. Declared in a _test.go file, so it never
// reaches the API-parity gate.
const MaxRequestAcceptanceItemsForTest = canonicalsign.MaxRequestAcceptanceItems

// The authentication page's documented example inputs (docexamples_test.go), for
// the tests in package helpers_test that reproduce the page. Declared in a _test.go
// file, so they never reach the API-parity gate.
const (
	DocAuthorityForTest     = docAuthority
	DocSingleHopBodyForTest = docSingleHopBody
	DocBrokerBodyForTest    = docBrokerBody
	DocDirectoryBodyForTest = docBody
)

// RawSignature describes a signature by its exact covered set and parameters, for
// the tests that need a signature the shipped signers refuse to make: no tag, a
// legacy Signature-Agent form, a member key that differs from the label, an
// incomplete coverage of an earlier signature, an alg other than the signer's or
// none at all. Declared in a _test.go file, so it never reaches the API-parity gate.
type RawSignature struct {
	Label            string
	Covered          []CoveredComponent
	Created, Expires int64
	Nonce, Tag       string
	// Alg replaces the signer's algorithm name when set; OmitAlg sends no alg.
	Alg     string
	OmitAlg bool
}

// SignRawForTest signs req with exactly raw, over whatever headers req already
// carries, replacing Signature-Input and Signature or, with appendMode, appending
// to them. It sets nothing else: the caller writes Content-Digest, Authorization
// and Signature-Agent as the case requires.
func SignRawForTest(req *http.Request, signer Signer, raw RawSignature, appendMode bool) error {
	alg := signer.Algorithm()
	if raw.Alg != "" {
		alg = raw.Alg
	}
	if raw.OmitAlg {
		alg = ""
	}
	p := sigParams{
		Label: raw.Label, Covered: raw.Covered, KeyID: signer.KeyID(), Alg: alg,
		Created: raw.Created, Expires: raw.Expires, Nonce: raw.Nonce, Tag: raw.Tag,
	}
	mode := sigWriteSet
	if appendMode {
		mode = sigWriteAppend
	}
	return signWithParams(context.Background(), req, p, signer, mode)
}

// FORACovered is the covered set the shipped signer gives a FORA RPC signature
// labelled label on req.
func FORACovered(req *http.Request, label string) []CoveredComponent { return coveredFor(req, label) }

// CorpusOutcomeForTest is the corpus outcome of err for the row at pointer, as the
// emitters write it, for the external replays: a refusal that carries no reason token
// fails t. Declared in a _test.go file, so it never reaches the API-parity gate.
func CorpusOutcomeForTest(t *testing.T, pointer string, err error) string {
	t.Helper()
	return corpusOutcome(t, pointer, err)
}

// WBASignatureAgentRow is one verifier row of wba-signature-agent-vectors.json, the
// type its emitter writes, for the external replay. Declared in a _test.go file, so
// it never reaches the API-parity gate.
type WBASignatureAgentRow = wbaSignatureAgentVector

// WBARowRequestForTest rebuilds the request r describes, as the emitters do.
func WBARowRequestForTest(t *testing.T, r WBASignatureAgentRow) (*http.Request, []byte) {
	t.Helper()
	return r.request(t, r.Name)
}
