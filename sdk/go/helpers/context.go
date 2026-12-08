package helpers

import (
	"context"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/verifiedctx"
)

// The readers of the verified signature(s) a request's context carries. Only the
// SDK's server face fills that slot (internal/verifiedctx), so a value read here is
// one the SDK verified. An application with its own verifying middleware carries its
// result under its own context key.

// signatureAgentKey carries the key-directory origin of the signature being
// verified for the duration of its key resolution.
type signatureAgentKey struct{}

// WithSignatureAgent returns a copy of ctx carrying dir, the https origin of the
// key directory a signature's covered Signature-Agent member names. The resolved
// verify entrypoints thread it before resolving each signature's key, a fresh
// value per signature, so a KeyResolver fetches keys from the directory that
// signature commits to.
func WithSignatureAgent(ctx context.Context, dir string) context.Context {
	return context.WithValue(ctx, signatureAgentKey{}, dir)
}

// SignatureAgentFromContext returns the key-directory origin threaded by the
// resolved verify entrypoints for the signature being resolved, or "" when none
// was set.
func SignatureAgentFromContext(ctx context.Context) string {
	v, _ := ctx.Value(signatureAgentKey{}).(string)
	return v
}

// FromContext returns the first verified signature of the request, in header order,
// or nil when ctx carries none.
func FromContext(ctx context.Context) *VerifiedRequest {
	sigs := AllSignaturesFromContext(ctx)
	if len(sigs) == 0 {
		return nil
	}
	return &sigs[0]
}

// AllSignaturesFromContext returns every verified signature of the request, in header
// order, or nil when ctx carries none.
func AllSignaturesFromContext(ctx context.Context) []VerifiedRequest {
	sigs, _ := verifiedctx.From(ctx).([]VerifiedRequest)
	return sigs
}
