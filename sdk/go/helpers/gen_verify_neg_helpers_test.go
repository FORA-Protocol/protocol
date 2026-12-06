package helpers

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"testing"
	"time"
)

// verifyRequestNegVector mirrors the NegVerifyVector shape the TS/py server-verify
// parity suites read. It is a fully-formed SINGLE-SIG request whose verification
// MUST be rejected, tagged with the exact reason token the connectserver taxonomy
// (classify.go RejectReason.String()) assigns — proven by running the REAL Go
// verify path (VerifyRequest + the replay orchestration) against the vector and
// asserting it produces that reason. The port reconstructs the request from these
// fields, injects resolver_pubkey for keyid, pins the clock to `now`, and asserts
// the same rejection.
type verifyRequestNegVector struct {
	verifyRequestRow
	// ExpectedReason is RejectReason.String() for the Go rejection, "" for a
	// request the verifier accepts (the accept corpus).
	ExpectedReason string `json:"expected_reason"`
	// ExpectedAcceptSignature is the Accept-Signature value the verifier answers
	// the rejection with (helpers.AcceptSignatureFor), "" when it answers with
	// none: a refusal for a missing component or a refused form names what the
	// profile requires, a well-formed signature that fails does not.
	ExpectedAcceptSignature string `json:"expected_accept_signature,omitempty"`
	// ExpectedSignatureAgent is the key-directory origin an accepted request's
	// signature names (VerifiedRequest.SignatureAgent); accept corpus only.
	ExpectedSignatureAgent string `json:"expected_signature_agent,omitempty"`
	// Replay marks the neg_replay case: the same request is presented twice; the
	// SECOND presentation is the one that must be rejected as "replay".
	Replay bool `json:"replay,omitempty"`
	// Outcome is "accepted", or "refused:<token>" with the reject reason. Only the rows
	// added for the ceiling on a signature's lifetime carry it (statesOutcome): the list's
	// older rows move to the column with the whole list.
	Outcome       string `json:"outcome,omitempty"`
	statesOutcome bool
}

// verifyRequestRow is the request part of every single-signature verify vector: its
// name, the wire columns (vectorWire) and the key and clock the verifier is given.
type verifyRequestRow struct {
	Name string `json:"name"`
	vectorWire
	// KeyID is the keyid the request's Signature-Input claims.
	KeyID string `json:"keyid"`
	// ResolverKeyID / ResolverPubkeyB64URL describe the key the injected resolver
	// serves: for most cases resolver_keyid==keyid and the pubkey is the true
	// signer key; for neg_wrong_key the resolver serves a DIFFERENT (wrong) key so
	// the crypto check fails.
	ResolverKeyID        string `json:"resolver_keyid"`
	ResolverPubkeyB64URL string `json:"resolver_pubkey_b64url"`
	// Now is the verifier clock the case is pinned to (inside the window except for
	// neg_expired, which is post-expiry).
	Now int64 `json:"now"`
}

// negRow is the verify row for r under name, the single-signature corpora's fixed
// key served under its own keyid, at the clock now.
func negRow(name string, r negRequest, pubB64 string, now int64) verifyRequestRow {
	return verifyRequestRow{
		Name: name, vectorWire: r.wire(),
		KeyID: negKeyID, ResolverKeyID: negKeyID, ResolverPubkeyB64URL: pubB64, Now: now,
	}
}

// wire is the wire columns of the signed request r.
func (r negRequest) wire() vectorWire { return signedWire(r.req, r.body) }

// negRequest is one signed request the negative emitter mutates into a reject case.
type negRequest struct {
	method, url    string
	body           []byte
	authorization  string
	signatureAgent string // the Signature-Agent header value
	req            *http.Request
	sigInput       string
	sig            string
	contentDigest  string
}

// Fixed request material for the single-signature verify corpora.
const (
	negMethod   = "POST"
	negURL      = "https://broker.example/fora.v1.BrokerService/Fetch"
	negKeyID    = "mcp.v1"
	negCreated  = int64(1_700_000_000)
	negExpires  = int64(1_700_000_300)
	negFreshNow = int64(1_700_000_100) // inside window
	negStaleNow = int64(1_700_000_400) // past expires
	negAgent    = "https://agent.example"
)

var negBody = []byte(`{"uri":"https://cdn.example/neg"}`)

// signNegBase signs a fixed request with the neg-vector signer (seed 0x77) and
// returns the wire artifacts, so each negative is a real signature the Go verifier
// accepts before the case-specific mutation flips it to a rejection.
func signNegBase(t *testing.T, seed []byte) negRequest {
	t.Helper()
	return signNegBaseWith(t, seed, "Bearer neg-token")
}

// signNegBaseWith is signNegBase over an explicit Authorization value, so a base
// can be signed with the EMPTY value an agent holding no token binds.
//
// The base is the production signature in every parameter, but its member names
// the bare origin, sig1="https://agent.example": the form SDK v1.2 and earlier
// sent, which every FORA verifier still accepts and completes to the well-known
// key directory URL, signed by hand (negHandBaseWith). That keeps these verifier
// corpora byte-identical for the Python and TypeScript replays;
// wba-signature-agent-vectors.json carries the URL form.
func signNegBaseWith(t *testing.T, seed []byte, authorization string) negRequest {
	t.Helper()
	req, signer, p := negHandBaseWith(t, seed, authorization, signatureAgentMember("sig1", negAgent))
	if err := signWithParams(context.Background(), req, p, signer, sigWriteSet); err != nil {
		t.Fatalf("neg base: sign: %v", err)
	}
	return negFrom(req, authorization)
}

func negFrom(req *http.Request, authorization string) negRequest {
	return negRequest{
		method: negMethod, url: negURL, body: negBody,
		authorization: authorization, signatureAgent: req.Header.Get(SignatureAgentHeader), req: req,
		sigInput:      req.Header.Get("Signature-Input"),
		sig:           req.Header.Get("Signature"),
		contentDigest: req.Header.Get("Content-Digest"),
	}
}

// signNegByHand signs the fixed request with exactly the parameters edit leaves:
// the production signer's sig1 parameters edited, under the Signature-Agent header
// agentHeader. It builds the signatures the shipped signer refuses to make — no
// tag, the legacy or bare Signature-Agent form, a missing component — as an
// outdated or hostile signer would.
func signNegByHand(t *testing.T, seed []byte, agentHeader string, edit func(*sigParams)) negRequest {
	t.Helper()
	req, signer, p := negHandBase(t, seed, agentHeader)
	edit(&p)
	if err := signWithParams(context.Background(), req, p, signer, sigWriteSet); err != nil {
		t.Fatalf("neg by hand: sign: %v", err)
	}
	return negFrom(req, "")
}

// signNegByHandAlg signs the fixed request with the production signer's sig1
// parameters and the alg parameter a says. It writes the inner list itself:
// signWithParams re-renders it, and the renderer leaves out an empty alg.
func signNegByHandAlg(t *testing.T, seed []byte, agentHeader string, a sigAlg) negRequest {
	t.Helper()
	req, signer, p := negHandBase(t, seed, agentHeader)
	p.RawInner = innerWithAlg(p, a)
	base, err := buildSignatureBase(req, p)
	if err != nil {
		t.Fatalf("neg by hand: base: %v", err)
	}
	sig, err := signer.Sign(context.Background(), []byte(base))
	if err != nil {
		t.Fatalf("neg by hand: sign: %v", err)
	}
	req.Header.Set("Signature-Input", p.Label+"="+p.RawInner)
	req.Header.Set("Signature", p.Label+"=:"+base64.StdEncoding.EncodeToString(sig)+":")
	return negFrom(req, "")
}

// negHandBase is the request, signer and production sig1 parameters a hand-signed
// vector starts from, under the Signature-Agent header agentHeader.
func negHandBase(t *testing.T, seed []byte, agentHeader string) (*http.Request, Signer, sigParams) {
	t.Helper()
	return negHandBaseWith(t, seed, "", agentHeader)
}

// negHandBaseWith is negHandBase over an explicit Authorization value.
func negHandBaseWith(t *testing.T, seed []byte, authorization, agentHeader string) (*http.Request, Signer, sigParams) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), negMethod, negURL, nil)
	if err != nil {
		t.Fatalf("neg by hand: new request: %v", err)
	}
	req.Header.Set("Authorization", authorization)
	req.Header.Set("Content-Digest", ContentDigest(negBody))
	req.Header.Set(SignatureAgentHeader, agentHeader)
	signer, err := NewEd25519SignerFromSeed(negKeyID, seed)
	if err != nil {
		t.Fatalf("neg by hand: signer: %v", err)
	}
	return req, signer, requestSigParams(req, "sig1", signer, SignOptions{Created: negCreated, Expires: negExpires})
}

// verifyNegOutcome drives the REAL Go verify path (VerifyMultisigRequestResolved,
// then the connectserver replay orchestration when replaySeen!=nil) over a
// reconstructed request and returns the classified reject reason token and the
// Accept-Signature value the refusal carries — the authoritative oracle the
// emitted expectations are taken from. For an accepted request it returns "" and
// the directory the signature names.
func verifyNegOutcome(
	t *testing.T, v verifyRequestNegVector, resolverPub ed25519.PublicKey,
	replaySeen map[string]bool,
) (reason, accept, directory string) {
	t.Helper()
	sigs, verr := verifyNegRequest(t, v.verifyRequestRow, resolverPub)
	if verr != nil {
		accept, _ := AcceptSignatureFor(verr)
		return classifyNegReason(verr), accept, ""
	}
	// Replay orchestration mirrors connectserver.serverConfig.verify: the nonce is
	// keyid+"\x00"+std-base64(sig); a seen nonce classifies as "replay".
	for i := range sigs {
		nonce := sigs[i].KeyID + "\x00" + sigs[i].Signature
		if replaySeen != nil {
			if replaySeen[nonce] {
				return "replay", "", ""
			}
			replaySeen[nonce] = true
		}
	}
	return "", "", sigs[0].SignatureAgent
}

// verifyNegRequest runs the REAL VerifyMultisigRequestResolved over the request v
// describes, with a resolver serving resolverPub (nil: no key) under v's resolver
// keyid, at v's clock.
func verifyNegRequest(
	t *testing.T,
	v verifyRequestRow,
	resolverPub ed25519.PublicKey,
) ([]VerifiedRequest, error) {
	t.Helper()
	req, body := v.request(t, v.Name)
	resolver := NewStaticKeyResolver(map[string]ed25519.PublicKey{})
	if resolverPub != nil {
		resolver.Put(v.ResolverKeyID, resolverPub)
	}
	return VerifyMultisigRequestResolved(
		context.Background(),
		req,
		body,
		resolver,
		VerifyOptions{Now: time.Unix(v.Now, 0)},
	)
}

// classifyNegReason mirrors connectserver.ClassifyReject over the helpers
// sentinels: the hop budget and an incomplete coverage of an earlier signature
// have their own tokens, and every other signature-authenticity, form, freshness
// or key failure is the default "signature" token.
func classifyNegReason(err error) string {
	switch {
	case errors.Is(err, ErrTooManyHops):
		return "hop_budget"
	case errors.Is(err, ErrBrokenSignatureChain):
		return "broken_chain"
	default:
		return "signature"
	}
}
