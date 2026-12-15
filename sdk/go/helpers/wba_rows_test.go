package helpers_test

// The rows of testdata/wba-signature-agent-vectors.json as the replays read them, the
// faces they drive, and the exported error each Signature-Agent reason token stands
// for.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// wbaSentinels pairs each Signature-Agent reason token with the exported error
// that carries it: a caller that matches the error with errors.Is sees the same
// refusals as one that compares the token (RefusalReason).
var wbaSentinels = map[string]error{
	"signature_agent_form":              helpers.ErrSignatureAgentForm,
	"signature_agent_ignored":           helpers.ErrSignatureAgentIgnored,
	"signature_agent_not_origin":        helpers.ErrSignatureAgentNotOrigin,
	"signature_agent_not_key_directory": helpers.ErrSignatureAgentNotKeyDirectory,
	"signature_agent_required":          helpers.ErrSignatureAgentRequired,
}

// wbaCorpus is the corpus file as the verifier replays read it.
type wbaCorpus struct {
	Draft   string                    `json:"draft"`
	Vectors []vectorio.WBAVerifierRow `json:"vectors"`
}

// loadWBACorpus reads the corpus and refuses one with no verifier row.
func loadWBACorpus(t *testing.T) wbaCorpus {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", vectorio.WBASignatureAgentFile))
	if err != nil {
		t.Fatal(err)
	}
	var c wbaCorpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Vectors) == 0 {
		t.Fatal("the corpus has no vectors")
	}
	return c
}

// wbaRowResolver is the resolver a row names: its one key, under its keyid.
func wbaRowResolver(t *testing.T, r vectorio.WBAVerifierRow) helpers.KeyResolver {
	t.Helper()
	pub, err := base64.RawURLEncoding.DecodeString(r.ResolverPubkeyB64URL)
	if err != nil {
		t.Fatal(err)
	}
	return helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{r.ResolverKeyID: pub})
}

// wbaRowRequest rebuilds the request r describes, as the emitter does.
func wbaRowRequest(t *testing.T, r vectorio.WBAVerifierRow) (*http.Request, []byte) {
	t.Helper()
	req, body, err := r.Request()
	if err != nil {
		t.Fatalf("%s: %v", r.Name, err)
	}
	return req, body
}

// verifyWBARow verifies a row's request through VerifyRequestResolved with a
// resolver that records the directory origin it was handed.
func verifyWBARow(
	t *testing.T,
	r vectorio.WBAVerifierRow,
) (vr *helpers.VerifiedRequest, resolvedIn string, err error) {
	t.Helper()
	spy := &signatureAgentSpyResolver{
		delegate:  wbaRowResolver(t, r),
		onResolve: func(ctx context.Context, _ string) { resolvedIn = helpers.SignatureAgentFromContext(ctx) },
	}
	req, body := wbaRowRequest(t, r)
	vr, err = helpers.VerifyRequestResolved(context.Background(), req, body, spy,
		helpers.VerifyOptions{Now: time.Unix(r.Now, 0)})
	return vr, resolvedIn, err
}

// wbaSigningFace signs as one key with the Signature-Agent value it is given, and
// returns the Signature-Agent field it wrote.
type wbaSigningFace func(t *testing.T, value string) (string, error)

// wbaSigningFaces is each helpers signing face, signing as one key under its
// thumbprint, the keyid a delivery proof requires.
func wbaSigningFaces(t *testing.T) map[string]wbaSigningFace {
	t.Helper()
	key := harness.Key(t, "wba-signer-corpus")
	signer, _ := stack.Signer(t, key)
	created := harness.NewClock(t).Unix()
	body := []byte(`{"q":1}`)
	options := func(value string) helpers.SignOptions {
		return helpers.SignOptions{Created: created, Expires: created + 60, SignatureAgent: value}
	}
	request := func(t *testing.T) *http.Request {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, vectorio.ExchangeURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	return map[string]wbaSigningFace{
		"SignRequest": func(t *testing.T, value string) (string, error) {
			req := request(t)
			err := helpers.SignRequest(context.Background(), req, body, signer, options(value))
			return req.Header.Get(helpers.SignatureAgentHeader), err
		},
		"AppendSignature": func(t *testing.T, value string) (string, error) {
			req := request(t)
			err := helpers.AppendSignature(context.Background(), req, body, signer, options(value))
			return req.Header.Get(helpers.SignatureAgentHeader), err
		},
		"SignAgentBinding": func(_ *testing.T, value string) (string, error) {
			binding, err := helpers.SignAgentBinding(context.Background(), signer, key.Public, helpers.PoPOptions{
				URL: vectorio.ExchangeURL, Created: created, Expires: created + 60, SignatureAgent: value,
			})
			return binding.SignatureAgent, err
		},
	}
}
