package helpers

import (
	"context"
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// signRequestVector mirrors the SignRequestVector shape the py parity test reads.
// It records the exact bytes the Go SignRequest emits (signature base,
// Signature-Input, Signature) plus everything the port needs to reproduce them
// (method, absolute URL, body, authorization, created/expires, seed) and to
// round-trip verify (pubkey, content-digest).
type signRequestVector struct {
	Name          string `json:"name"`
	Method        string `json:"method"`
	URL           string `json:"url"`
	BodyHex       string `json:"body_hex"`
	Authorization string `json:"authorization"`
	// SignatureAgent is the signer's key-directory origin, the SignOptions input.
	// The Signature-Agent header it produces is in emitted_headers.
	SignatureAgent string `json:"signature_agent"`
	// AppendOnly marks a vector signed through AppendSignature (the relay path)
	// rather than SignRequest.
	AppendOnly bool   `json:"append_only,omitempty"`
	KeyID      string `json:"keyid"`
	Created    int64  `json:"created"`
	Expires    int64  `json:"expires"`
	// Nonce is the RFC 9421 nonce passed to the signer; absent when none was.
	Nonce          string `json:"nonce,omitempty"`
	SignerSeedHex  string `json:"signer_seed_hex"`
	PubkeyB64URL   string `json:"pubkey_b64url"`
	ContentDigest  string `json:"content_digest"`
	SignatureBase  string `json:"signature_base"`
	SignatureInput string `json:"signature_input"`
	Signature      string `json:"signature"`
	// EmittedHeaders is what the SIGNER puts on a bare request, lowercased —
	// not the full header set a live client sends, which also carries
	// content-type, the Connect protocol version and an accept-encoding.
	//
	// Every other field here records what was SIGNED. This one records what is
	// SENT, and the two are different claims: the covered set binds authorization
	// and signature-agent unconditionally, empty values included, so a verifier
	// needs them present on the wire to rebuild the base and refuses the request
	// when they are absent. A port can agree byte-for-byte on the signature and
	// still be unable to complete a single call.
	//
	// A LIST per name, read with Values, because that is what the verifier reads:
	// it joins repeated values with ", " before rebuilding the base, so a duplicated
	// covered header breaks a correct signature. A map of single strings cannot
	// express that, and a gate that cannot express the failure cannot catch it.
	EmittedHeaders map[string][]string `json:"emitted_headers"`
	// Outcome is always "accepted": the operation refuses no row of this list.
	Outcome string `json:"outcome"`
}

// Fixed 64-byte nonces (bytes 0..63, 64..127, 128..191, 192..255, base64url),
// the length the signing transports emit.
const (
	nonce64A = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-Pw"
	nonce64B = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-fw"
	nonce64C = "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp-goaKjpKWmp6ipqqusra6vsLGys7S1tre4ubq7vL2-vw"
	nonce64D = "wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t_g4eLj5OXm5-jp6uvs7e7v8PHy8_T19vf4-fr7_P3-_w"
)

// signSpec is one request to sign.
type signSpec struct {
	name           string
	method         string
	url            string
	body           []byte
	authorization  string
	signatureAgent string
	// appendOnly signs through AppendSignature rather than SignRequest — the
	// RELAY path. It binds the same covered set and reaches the same
	// bindAuthorization, so the emitted set is pinned for the relay leg too.
	appendOnly bool
	// nonce is passed as SignOptions.Nonce; empty signs without one.
	nonce string
	// seed, keyid and the window default to the fixture values above; the
	// documentation examples override them.
	seed             []byte
	keyid            string
	created, expires int64
}

// docSignSpec signs a documentation example with the example's own key and window.
func docSignSpec(t *testing.T, name string, ex vectorio.DocExample) signSpec {
	t.Helper()
	seed := harness.SeedBytes(ex.SeedHex)
	return signSpec{
		name: name, method: "POST", url: vectorio.DocTarget, body: []byte(ex.Body),
		signatureAgent: ex.Origin, nonce: ex.Nonce,
		seed: seed, keyid: seedThumbprint(t, seed), created: ex.Created, expires: ex.Expires,
	}
}

// buildSignRequestVectors signs a fixed set of requests with the REAL Go
// SignRequest, or AppendSignature for the appendOnly cases, and records the exact
// bytes it emits. Covered set is exactly @method @target-uri content-digest
// authorization "signature-agent";key="sig1" (no entitlement-token header present,
// so coveredFor never appends the conditional entitlement component).
// created/expires are non-zero pinned windows (the fixture's, reused from the pop
// emitter, or a documentation example's own) so renderParamsTail never drops them.
// Several vectors bind an empty Authorization, which is still sent. Every vector
// names an https Signature-Agent origin: a signer refuses to sign without one
// (ErrSignatureAgentRequired), so the corpus has no empty Signature-Agent case.
func buildSignRequestVectors(t *testing.T) []signRequestVector {
	t.Helper()
	specs := slices.Concat(plainSignSpecs(), nonceSignSpecs(), []signSpec{
		// The authentication page's Single-Hop Example. Reproducing it proves the page
		// and the SDKs describe one wire format.
		docSignSpec(t, "doc_single_hop_example", vectorio.DocSingleHop),
		// The page's Multi-Hop Example (Broker): a query the Broker originated and
		// signed alone.
		docSignSpec(t, "doc_broker_example", vectorio.DocBroker),
	})
	out := make([]signRequestVector, 0, len(specs))
	for _, s := range specs {
		out = append(out, signRequestVectorOf(t, s))
	}
	return out
}

func plainSignSpecs() []signSpec {
	return []signSpec{
		{
			name:           "post_with_authorization",
			method:         "POST",
			url:            "https://broker.example/fora.v1.BrokerService/Fetch",
			body:           []byte(`{"uri":"https://cdn.example/doc"}`),
			authorization:  "Bearer token-123",
			signatureAgent: "https://agent.example",
		},
		{
			// An empty Authorization is still bound and still sent.
			name:           "post_empty_authorization_bound",
			method:         "POST",
			url:            "https://broker.example/fora.v1.BrokerService/Fetch?trace=1",
			body:           []byte(`{"uri":"https://cdn.example/other"}`),
			authorization:  "",
			signatureAgent: "https://agent.example:8443",
		},
		{
			// The RELAY leg. Appending to an unsigned request produces the sig1 a
			// SignRequest would, so what this vector adds over the two above is the
			// emitted set of the relay path.
			name:           "append_relay_leg",
			method:         "POST",
			url:            "https://broker.example/fora.v1.BrokerService/Fetch",
			body:           []byte(`{"uri":"https://cdn.example/relayed"}`),
			authorization:  "",
			signatureAgent: "https://relay.example",
			appendOnly:     true,
		},
	}
}

// nonceSignSpecs are the cases carrying a nonce, as the signing transports do.
func nonceSignSpecs() []signSpec {
	return []signSpec{
		{
			// A fixed 64-byte nonce, as the signing transports emit a random one.
			// Pins where the nonce sits in the parameter tail.
			name:           "post_with_nonce",
			method:         "POST",
			url:            "https://broker.example/fora.v1.BrokerService/Fetch",
			body:           []byte(`{"uri":"https://cdn.example/doc"}`),
			authorization:  "Bearer token-123",
			signatureAgent: "https://agent.example",
			nonce:          nonce64A,
		},
		{
			name:           "post_empty_authorization_bound_with_nonce",
			method:         "POST",
			url:            "https://broker.example/fora.v1.BrokerService/Fetch?trace=1",
			body:           []byte(`{"uri":"https://cdn.example/other"}`),
			authorization:  "",
			signatureAgent: "https://agent.example:8443",
			nonce:          nonce64B,
		},
		{
			name:           "append_relay_leg_with_nonce",
			method:         "POST",
			url:            "https://broker.example/fora.v1.BrokerService/Fetch",
			body:           []byte(`{"uri":"https://cdn.example/relayed"}`),
			authorization:  "",
			signatureAgent: "https://relay.example",
			appendOnly:     true,
			nonce:          nonce64C,
		},
	}
}

// signRequestVectorOf signs s and records what the signer emitted.
func signRequestVectorOf(t *testing.T, s signSpec) signRequestVector {
	t.Helper()
	req, opts, sSeed, sKeyID := signSpecRequest(t, s)
	sCreated, sExpires := opts.Created, opts.Expires
	params := sigParams{
		Label: "sig1", Covered: coveredFor(req, "sig1"), KeyID: sKeyID, Alg: AlgEd25519,
		Created: sCreated, Expires: sExpires, Nonce: s.nonce, Tag: WBATag,
	}
	base, err := buildSignatureBase(req, params)
	if err != nil {
		t.Fatalf("%s: build base: %v", s.name, err)
	}
	// The request was built bare, so what it carries after signing IS the
	// signer's contribution.
	emitted := make(map[string][]string, len(req.Header))
	for name := range req.Header {
		emitted[strings.ToLower(name)] = req.Header.Values(name)
	}
	return signRequestVector{
		Outcome: vectorio.Accepted,
		Name:    s.name, Method: s.method, URL: s.url, BodyHex: hex.EncodeToString(s.body),
		Authorization: s.authorization, SignatureAgent: s.signatureAgent, AppendOnly: s.appendOnly,
		KeyID: sKeyID, Created: sCreated, Expires: sExpires, Nonce: s.nonce,
		SignerSeedHex: hex.EncodeToString(sSeed), PubkeyB64URL: seedPublicB64(sSeed),
		ContentDigest: req.Header.Get("Content-Digest"), SignatureBase: base,
		SignatureInput: req.Header.Get("Signature-Input"), Signature: req.Header.Get("Signature"),
		EmittedHeaders: emitted,
	}
}

// signSpecRequest builds the request s describes, signs it, and returns it with the
// options, seed and keyid it was signed with.
func signSpecRequest(t *testing.T, s signSpec) (*http.Request, SignOptions, []byte, string) {
	t.Helper()
	const (
		keyid   = "mcp.v1"
		created = int64(1_700_000_000)
		expires = int64(1_700_000_300)
	)
	sSeed, sKeyID, sCreated, sExpires := fixedSeed(0x55), keyid, created, expires
	if s.seed != nil {
		sSeed, sKeyID, sCreated, sExpires = s.seed, s.keyid, s.created, s.expires
	}
	req, err := http.NewRequestWithContext(t.Context(), s.method, s.url, nil)
	if err != nil {
		t.Fatalf("%s: new request: %v", s.name, err)
	}
	if s.authorization != "" {
		req.Header.Set("Authorization", s.authorization)
	}
	signer, err := NewEd25519SignerFromSeed(sKeyID, sSeed)
	if err != nil {
		t.Fatalf("%s: signer: %v", s.name, err)
	}
	sign := SignRequest
	if s.appendOnly {
		sign = AppendSignature
	}
	opts := SignOptions{Created: sCreated, Expires: sExpires, Nonce: s.nonce, SignatureAgent: s.signatureAgent}
	if err := sign(context.Background(), req, s.body, signer, opts); err != nil {
		t.Fatalf("%s: sign: %v", s.name, err)
	}
	return req, opts, sSeed, sKeyID
}
