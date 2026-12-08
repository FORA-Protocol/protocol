package helpers_test

// A caller-supplied nonce must use only base64url characters. Without the check,
// a quote in the nonce ends the quoted parameter early, and the Go, Python and
// TypeScript SDKs write different bytes for the same input. The same cases are
// tested in the Python and TypeScript SDKs.

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

func TestSignHelpers_RejectNonceOutsideBase64url(t *testing.T) {
	signer, _, _ := mustSigner(t, harness.AgentKeyID)
	sign := map[string]func(context.Context, *http.Request, []byte, helpers.Signer, helpers.SignOptions) error{
		"SignRequest":     helpers.SignRequest,
		"AppendSignature": helpers.AppendSignature,
	}
	for name, fn := range sign {
		for _, nonce := range []string{`abc";expires=1`, `a\b`, "a b", "abc=", "a+b/c", "é"} {
			t.Run(name+"/"+nonce, func(t *testing.T) {
				req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://broker.example/x", nil)
				err := fn(
					context.Background(),
					req,
					nil,
					signer,
					helpers.SignOptions{SignatureAgent: tAgent, Created: 1, Expires: 2, Nonce: nonce},
				)
				if !errors.Is(err, helpers.ErrInvalidNonce) {
					t.Fatalf("err = %v, want ErrInvalidNonce", err)
				}
				if req.Header.Get("Signature") != "" {
					t.Fatal("a rejected nonce must not leave a Signature header")
				}
			})
		}
		t.Run(name+"/valid", func(t *testing.T) {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://broker.example/x", nil)
			if err := fn(
				context.Background(),
				req,
				nil,
				signer,
				helpers.SignOptions{SignatureAgent: tAgent, Created: 1, Expires: 2, Nonce: "AZaz09-_"},
			); err != nil {
				t.Fatalf("valid nonce refused: %v", err)
			}
		})
	}
}
