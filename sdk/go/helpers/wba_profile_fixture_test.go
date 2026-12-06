package helpers_test

// The requests that the Web Bot Auth profile tests sign by hand, and the resolver that
// records what the verifier asked it.

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// signatureAgentSpyResolver delegates Resolve to a real KeyResolver and calls
// onResolve with the context so a test can inspect what the SDK threaded in.
type signatureAgentSpyResolver struct {
	delegate  helpers.KeyResolver
	onResolve func(ctx context.Context, keyID string)
}

func (s *signatureAgentSpyResolver) Resolve(ctx context.Context, keyID string) (ed25519.PublicKey, error) {
	if s.onResolve != nil {
		s.onResolve(ctx, keyID)
	}
	return s.delegate.Resolve(ctx, keyID)
}

var _ helpers.KeyResolver = (*signatureAgentSpyResolver)(nil)

// profileRequest is a fresh FORA RPC request carrying an empty Authorization and
// the Content-Digest of body, ready for a hand-made signature.
func profileRequest(t *testing.T, body []byte, signatureAgent string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(
		context.Background(), http.MethodPost, vectorio.ExchangeURL+"/fora.v1.ExchangeService/Execute", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "")
	req.Header.Set("Content-Digest", helpers.ContentDigest(body))
	if signatureAgent != "" {
		req.Header.Set(helpers.SignatureAgentHeader, signatureAgent)
	}
	return req
}

// rawSign signs req by hand with the FORA covered set, edited by edit, and the
// fixture window, nonce-free.
func rawSign(t *testing.T, req *http.Request, signer helpers.Signer, edit func(*helpers.RawSignature)) {
	t.Helper()
	raw := helpers.RawSignature{
		Label: "sig1", Covered: helpers.FORACovered(req, "sig1"),
		Created: tCreated, Expires: tExpires, Tag: helpers.WBATag,
	}
	if edit != nil {
		edit(&raw)
	}
	if err := helpers.SignRawForTest(req, signer, raw, false); err != nil {
		t.Fatalf("sign by hand: %v", err)
	}
}

func plainCovered(names ...string) []helpers.CoveredComponent {
	out := make([]helpers.CoveredComponent, 0, len(names))
	for _, n := range names {
		out = append(out, helpers.CoveredComponent{Name: n})
	}
	return out
}

func memberCovered(key string) helpers.CoveredComponent {
	return helpers.CoveredComponent{Name: "signature-agent", Params: []helpers.ComponentParam{{Key: "key", Val: key}}}
}

var foraRPC = []string{"@method", "@target-uri", "content-digest", "authorization"}
