package helpers

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"testing"

	"buf.build/gen/go/bufbuild/protovalidate/protocolbuffers/go/buf/validate"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/FORA-Protocol/protocol/conformance"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/canonicalsign"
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

// StaticDirectoryKeys is a DirectoryKeyResolver for a multi-signature test: it resolves a
// key id only under the key directory it was registered with, keyed by the directory, a
// space and the key id, so a signature resolved through the wrong member fails. Declared
// in a _test.go file, so it never reaches the API-parity gate.
type StaticDirectoryKeys map[string]ed25519.PublicKey

// Add registers pub under keyID in directory.
func (d StaticDirectoryKeys) Add(directory, keyID string, pub ed25519.PublicKey) {
	d[directory+" "+keyID] = pub
}

// Resolve returns the key registered under keyID in the directory the request names.
func (d StaticDirectoryKeys) Resolve(ctx context.Context, keyID string) (ed25519.PublicKey, error) {
	return d.ResolveInDirectory(ctx, SignatureAgentFromContext(ctx), keyID)
}

// ResolveInDirectory returns the key registered under keyID in directory.
func (d StaticDirectoryKeys) ResolveInDirectory(_ context.Context, directory, keyID string) (ed25519.PublicKey, error) {
	if pub, ok := d[directory+" "+keyID]; ok {
		return pub, nil
	}
	return nil, fmt.Errorf("%w: keyid=%q directory=%q", ErrUnknownKey, keyID, directory)
}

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

// CorruptFirstMemberForTest flips the first base64 character after the opening colon
// of the first Signature dictionary member: the member's signature bytes change and
// the wire form stays well formed, so a verifier refuses it as a signature failure,
// not a parse error.
func CorruptFirstMemberForTest(sig string) string {
	b := []byte(sig)
	for i := 0; i < len(b); i++ {
		if b[i] == ':' && i+1 < len(b) {
			if b[i+1] == 'A' {
				b[i+1] = 'B'
			} else {
				b[i+1] = 'A'
			}
			break
		}
	}
	return string(b)
}

// CrossFieldRuleIDsForTest is every message-level CEL id the contract declares, read
// from the generated descriptors rather than listed here. The license-term emitter
// and its replay both classify a violation as cross-field or field-level by this
// set, so they classify it alike.
func CrossFieldRuleIDsForTest(t *testing.T) map[string]bool {
	t.Helper()
	ids := map[string]bool{}
	conformance.EachMessage(func(md protoreflect.MessageDescriptor) {
		if opts := md.Options(); proto.HasExtension(opts, validate.E_Message) {
			rules, _ := proto.GetExtension(opts, validate.E_Message).(*validate.MessageRules)
			for _, c := range rules.GetCel() {
				ids[c.GetId()] = true
			}
		}
	})
	if len(ids) == 0 {
		t.Fatal("no message-level CEL ids found in the descriptor — every cross-field " +
			"violation would be classified as field-level")
	}
	return ids
}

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
