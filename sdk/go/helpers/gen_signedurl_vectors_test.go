package helpers

// The signed-URL corpus (testdata/signedurl-vectors.json): URLs signed with the real
// SignURLEd25519 and the outcome the real VerifyURLEd25519 reaches for each at its
// pinned clock. TestGenerateVectors (gen_vectors_test.go) renders and checks it with
// the other request-signing corpora.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/corpusrow"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// buildSignedURLVectors signs a set of URLs with the real signer, adds one URL for
// each URLFailure refused before the signature is verified, and records the outcome
// the real verifier reaches for each against its pinned clock.
func buildSignedURLVectors(t *testing.T) []signedURLVector {
	t.Helper()
	const (
		kid      = "ex.v1"
		expUnix  = int64(1_700_000_300)
		freshNow = int64(1_700_000_100) // before expiry
		staleNow = int64(1_700_000_400) // after expiry
	)
	exSeed := fixedSeed(0x11)
	exPriv := ed25519.NewKeyFromSeed(exSeed)
	exPub := exPriv.Public().(ed25519.PublicKey)

	// An agent key, so one vector is agent-bound (agent_id present).
	agentPub := ed25519.NewKeyFromSeed(fixedSeed(0x22)).Public().(ed25519.PublicKey)
	agentTP, err := Thumbprint(agentPub)
	if err != nil {
		t.Fatal(err)
	}

	expiry := time.Unix(expUnix, 0)
	exSeedHex := hex.EncodeToString(exSeed)
	pub := b64urlNoPad(exPub)

	signOrFail := func(rawURL, agentID string) SignedURL {
		su, err := SignURLEd25519(exPriv, kid, rawURL, agentID, expiry)
		if err != nil {
			t.Fatalf("sign %s: %v", rawURL, err)
		}
		return su
	}

	// emit signs `source` and records everything a sign-face port needs to
	// reproduce the exact `signed_url` string (source, agent_id, exp, signer seed).
	emit := func(name, source, agentID string, now int64) signedURLVector {
		return signedURLVector{
			Name: name, PubB64URL: pub, KID: kid,
			SignedURL:     signOrFail(source, agentID).URL,
			NowUnix:       now,
			SignerSeedHex: exSeedHex, SourceURL: source, AgentID: agentID, ExpUnix: expUnix,
		}
	}
	// unsigned records a URL no signer produced, refused before the signature check on
	// a fresh clock; the sign-face loops take accepted rows only, so they skip it.
	unsigned := func(name, rawURL string) signedURLVector {
		return signedURLVector{Name: name, PubB64URL: pub, KID: kid, SignedURL: rawURL, NowUnix: freshNow}
	}

	// Tampered: flip a byte in the signed valid URL's path so verify fails. Its
	// stored signed_url no longer matches a fresh sign of any source, so it is
	// NOT exercised by the positive (re-sign) parity loop (it is refused).
	tamperedAt := func(name string, now int64) signedURLVector {
		v := emit(name, "https://cdn.example/a?doc=1&z=9&a=2", "", now)
		v.SignedURL = strings.Replace(v.SignedURL, "/a?", "/x?", 1)
		return v
	}

	vectors := []signedURLVector{
		emit("valid_bearer_sorted_query", "https://cdn.example/a?doc=1&z=9&a=2", "", freshNow),
		emit("valid_agent_bound", "https://cdn.example/b?doc=7", agentTP, freshNow),
		emit("expired", "https://cdn.example/c", "", staleNow),
		// A URL is valid strictly before its exp, so at exp itself it is refused.
		emit("expired_at_exp", "https://cdn.example/d", "", expUnix),
		tamperedAt("tampered_path", freshNow),
		// The signature is checked before expiry, so a URL that fails both is refused
		// for its signature.
		tamperedAt("expired_and_tampered", staleNow),
		unsigned("missing_sig", "https://cdn.example/d?exp=1700000300&kid=ex.v1"),
		unsigned("missing_exp", "https://cdn.example/d?kid=ex.v1&sig=AAAA"),
		unsigned("exp_not_an_integer", "https://cdn.example/d?exp=soon&kid=ex.v1&sig=AAAA"),
		unsigned("sig_not_base64url", "https://cdn.example/d?exp=1700000300&kid=ex.v1&sig=%21%21"),
		// TRICKY vectors — the cases a `new URL()`/urlsplit-normalizing sign face
		// gets WRONG: mixed-case host, an explicit default :443, and a raw space or
		// percent in the PATH. Signed as OPAQUE BYTES, they MUST round-trip verbatim.
		emit("tricky_mixed_case_host", "https://CDN.Example/Doc?x=1", "", freshNow),
		emit("tricky_explicit_default_port", "https://cdn.example:443/doc?x=1", "", freshNow),
		emit("tricky_space_in_path", "https://cdn.example/a path/doc?x=1", "", freshNow),
		emit("tricky_percent_in_path", "https://cdn.example/Doc%2Fpart?z=9&a=2", "", freshNow),
	}
	for i := range vectors {
		vectors[i].Outcome = signedURLOutcome(t, vectors[i])
	}
	return vectors
}

// signedURLOutcome is what the real Go VerifyURLEd25519 answers for the vector at its
// clock, in the corpus outcome format: the oracle writes the outcome column.
func signedURLOutcome(t *testing.T, v signedURLVector) string {
	t.Helper()
	pubBytes, err := base64.RawURLEncoding.DecodeString(v.PubB64URL)
	if err != nil {
		t.Fatalf("%s: decode pub: %v", corpusrow.SignedURLPointer(v.Name), err)
	}
	_, err = VerifyURLEd25519(v.SignedURL, ed25519.PublicKey(pubBytes), time.Unix(v.NowUnix, 0))
	return vectorio.Outcome(err, ReasonOf(err))
}
