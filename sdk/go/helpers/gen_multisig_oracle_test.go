package helpers

// The oracle of the multi-signature corpus: the REAL VerifyMultisigRequestResolved
// over a request rebuilt from a vector's columns, with a resolver that finds a key
// only under the directory it was registered with. The emitter takes every
// expectation from it, and the self-consistency guard re-runs it over each emitted
// vector.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// pairResolver resolves a keyid only under the directory it was registered with.
type pairResolver map[string]ed25519.PublicKey

func (p pairResolver) Resolve(ctx context.Context, keyID string) (ed25519.PublicKey, error) {
	dir := SignatureAgentFromContext(ctx)
	if pub, ok := p[dir+" "+keyID]; ok {
		return pub, nil
	}
	return nil, fmt.Errorf("%w: keyid=%q directory=%q", ErrUnknownKey, keyID, dir)
}

// recordOracleOutcome stores on v what the REAL Go oracle reaches for it: the
// verified keyids and directories, the reject reason and the Accept-Signature
// value, and, on a row that states one, its outcome.
func recordOracleOutcome(t *testing.T, v *multisigChainVector) {
	t.Helper()
	keyids, dirs, reason, accept := multisigOracleOutcome(t, *v)
	v.ExpectedKeyIDs, v.ExpectedDirectories, v.ExpectedReason = keyids, dirs, reason
	v.ExpectedAcceptSignature = accept
	v.ExpectedVerified = reason == ""
	if v.statesOutcome {
		v.Outcome = vectorio.Outcome(reason)
	}
}

// multisigOracleOutcome drives the REAL VerifyMultisigRequestResolved over the
// reconstructed request with a (directory, keyid) resolver and the vector's hop
// budget, returning the verified keyids and directories on success, or the
// classified reject reason and the Accept-Signature value the refusal carries.
func multisigOracleOutcome(t *testing.T, v multisigChainVector) (keyids, dirs []string, reason, accept string) {
	t.Helper()
	req, body := vectorWire{
		Method: v.Method, URL: v.URL, BodyHex: v.BodyHex, Authorization: v.Authorization,
		SignatureAgent: v.SignatureAgent, ContentDigest: v.ContentDigest, SignatureInput: v.SignatureInput,
		Signature: v.Signature, OmitHeaders: v.OmitHeaders, ExtraHeaders: v.ExtraHeaders,
	}.request(t, v.Name)
	resolver := pairResolver{}
	for _, h := range v.Hops {
		raw, derr := base64.RawURLEncoding.DecodeString(h.PubkeyB64URL)
		if derr != nil {
			t.Fatalf("%s: decode hop pub: %v", v.Name, derr)
		}
		resolver[h.Directory+" "+h.KeyID] = ed25519.PublicKey(raw)
	}
	opts := VerifyOptions{Now: time.Unix(msNow, 0), MaxSignatures: v.MaxSignatures}
	verified, verr := VerifyMultisigRequestResolved(context.Background(), req, body, resolver, opts)
	if verr != nil {
		accept, _ = AcceptSignatureFor(verr)
		return nil, nil, classifyNegReason(verr), accept
	}
	for i := range verified {
		keyids = append(keyids, verified[i].KeyID)
		dirs = append(dirs, verified[i].SignatureAgent)
	}
	return keyids, dirs, "", ""
}

// verifyMultisigChainVector is the self-consistency guard: it re-runs the oracle
// over the emitted vector and asserts the recorded outcome matches.
func verifyMultisigChainVector(t *testing.T, v multisigChainVector) {
	t.Helper()
	keyids, dirs, reason, accept := multisigOracleOutcome(t, v)
	if reason != v.ExpectedReason || (reason == "") != v.ExpectedVerified || accept != v.ExpectedAcceptSignature ||
		strings.Join(keyids, ",") != strings.Join(v.ExpectedKeyIDs, ",") ||
		strings.Join(dirs, ",") != strings.Join(v.ExpectedDirectories, ",") {
		t.Fatalf("chain vector %s: oracle (%q, %v, %v), recorded (%q, %v, %v)", v.Name,
			reason, keyids, dirs, v.ExpectedReason, v.ExpectedKeyIDs, v.ExpectedDirectories)
	}
}
