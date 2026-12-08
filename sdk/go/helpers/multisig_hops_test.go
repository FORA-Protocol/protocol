package helpers_test

// The hops a multisig test signs with and the resolver and verify call it shares.

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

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

func resolverFor(hops ...hop) helpers.DirectoryKeyResolver {
	r := helpers.DirectoryKeyResolver{}
	for _, h := range hops {
		r.Add(h.origin, h.signer.KeyID(), h.pub)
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

// callerOf signs one request with hops, verifies it and names its caller.
func callerOf(t *testing.T, cover bool, hops ...hop) (helpers.VerifiedRequest, bool) {
	t.Helper()
	body := []byte(`{"q":1}`)
	req := profileRequest(t, body, "")
	signHops(t, req, body, cover, hops...)
	verified, err := verifyAll(t, req, body, resolverFor(hops...), 0)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return helpers.OutermostSigner(req.Header, verified)
}
