package helpers_test

// The hops a multisig test signs with and the resolver and verify call it shares.

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// directoryResolver resolves a keyid only in the directory it was registered
// under, so a signature resolved through the wrong member fails.
type directoryResolver map[string]ed25519.PublicKey

func (d directoryResolver) Resolve(ctx context.Context, keyID string) (ed25519.PublicKey, error) {
	dir := helpers.SignatureAgentFromContext(ctx)
	if pub, ok := d[dir+" "+keyID]; ok {
		return pub, nil
	}
	return nil, fmt.Errorf("%w: %s in %s", helpers.ErrUnknownKey, keyID, dir)
}

type hop struct {
	signer helpers.Signer
	pub    ed25519.PublicKey
	origin string
}

func newHop(t *testing.T, keyID, origin string) hop {
	t.Helper()
	signer, pub, _ := mustSigner(t, keyID)
	return hop{signer: signer, pub: pub, origin: origin}
}

func resolverFor(hops ...hop) directoryResolver {
	r := directoryResolver{}
	for _, h := range hops {
		r[h.origin+" "+h.signer.KeyID()] = h.pub
	}
	return r
}

// signHops signs req with the first hop through SignRequest and every later hop
// through AppendSignature, each with cover set as the CoverPrevious option.
func signHops(t *testing.T, req *http.Request, body []byte, cover bool, hops ...hop) {
	t.Helper()
	for i, h := range hops {
		opts := helpers.SignOptions{
			Created:        tCreated,
			Expires:        tExpires,
			SignatureAgent: h.origin,
			CoverPrevious:  cover,
		}
		var err error
		if i == 0 {
			err = helpers.SignRequest(context.Background(), req, body, h.signer, opts)
		} else {
			err = helpers.AppendSignature(context.Background(), req, body, h.signer, opts)
		}
		if err != nil {
			t.Fatalf("hop %d: %v", i, err)
		}
	}
}

func verifyAll(
	t *testing.T,
	req *http.Request,
	body []byte,
	r helpers.KeyResolver,
	max int,
) ([]helpers.VerifiedRequest, error) {
	t.Helper()
	return helpers.VerifyMultisigRequestResolved(context.Background(), req, body, r,
		helpers.VerifyOptions{Now: tNow, MaxSignatures: max})
}
