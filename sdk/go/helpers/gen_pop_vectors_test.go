package helpers

// The delivery-proof (retrieval proof of possession) golden-vector emitter:
// pop-vectors.json, the proofs the sdk/ts and sdk/python verify faces replay.
// Positive proofs are made by the SHIPPED SignAgentBinding; the shapes it refuses
// to make are signed by hand over the verbatim URL. Every expectation is taken
// from the REAL VerifyAgentBinding. TestGenerateVectors renders it and requires the
// committed file to match.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/wbadir"
)

// popSpec names one agent-binding proof: the inputs to the shipped signer, or, for
// a proof the signer refuses to make, the covered set and parameters to sign by
// hand.
type popSpec struct {
	name, url      string
	seed           []byte
	keyID          string
	directory      string
	nonce          string
	signatureAgent string // header value; "" means sig1=<member>, "-" none
	// member is a hand-signed proof's member value, parameters included; "" means "<directory>".
	member   string
	covered  []CoveredComponent // nil means the shipped signer
	tag      string
	lifetime int64  // the proof's window, expires − created; 0 means the emitter's
	alg      sigAlg // the alg of a proof signed by hand
	lowOrder bool   // presents harness.LowOrderKey() with the forgery it verifies
	unsigned bool   // no Signature-Input, Signature or Signature-Agent at all
	now      int64
	valid    bool
}

// signEdgePoP produces a positive PoP proof through the SHIPPED signer, so the
// goldens the other two languages replay are the bytes production emits rather
// than a second implementation living in a test.
func signEdgePoP(t *testing.T, priv ed25519.PrivateKey, sp popSpec, created, expires int64) AgentBinding {
	t.Helper()
	signer, err := NewEd25519Signer(sp.keyID, priv)
	if err != nil {
		t.Fatalf("%s: build agent-binding signer: %v", sp.name, err)
	}
	binding, err := SignAgentBinding(context.Background(), signer, priv.Public().(ed25519.PublicKey), PoPOptions{
		URL: sp.url, KeyID: sp.keyID, Created: created, Expires: expires, Method: http.MethodGet,
		SignatureAgent: sp.directory, Nonce: sp.nonce,
	})
	if err != nil {
		t.Fatalf("%s: sign agent binding: %v", sp.name, err)
	}
	return binding
}

// signEdgePoPByHand builds a proof the shipped signer refuses to make — a keyid
// that is not the signing key's thumbprint, no tag, a covered set the profile does
// not allow — over the verbatim URL. It reproduces what a hostile or outdated
// fetcher would actually put on the wire, which is what the edge verifier has to
// reject (or, for the legacy String form, accept).
func signEdgePoPByHand(priv ed25519.PrivateKey, sp popSpec, created, expires int64) (sigInput, sig string) {
	inner, base := handPoPBase(sp, priv.Public().(ed25519.PublicKey), created, expires)
	return popSignatureHeaders(inner, ed25519.Sign(priv, []byte(base)))
}

// forgedLowOrderPoP builds the proof a fetcher that holds no key sends: it presents the
// identity point, a key of low order, and carries the signature R = the identity point's
// encoding, S = 0, which that key verifies whatever the base, because [S]B and R + [k]A are
// both the identity point. crypto/ed25519.Verify, which does not refuse a key of low order,
// is asked to accept it.
func forgedLowOrderPoP(t *testing.T, sp popSpec, created, expires int64) (sigInput, sig string) {
	t.Helper()
	presented := harness.LowOrderKey()
	inner, base := handPoPBase(sp, presented, created, expires)
	forged := make([]byte, ed25519.SignatureSize)
	copy(forged, presented) // R, the identity point's encoding; S stays zero
	if !ed25519.Verify(presented, []byte(base), forged) {
		t.Fatalf("%s: the forgery does not verify under the identity point", vectorio.PopPointer(sp.name))
	}
	return popSignatureHeaders(inner, forged)
}

// lowOrderThumbprint is the RFC 7638 thumbprint of harness.LowOrderKey(), the SHA-256 of
// its canonical JWK, written here because helpers.Thumbprint and go-jose refuse to compute
// one for a key of low order.
func lowOrderThumbprint() string {
	canonical := `{"crv":"Ed25519","kty":"OKP","x":"` + b64urlNoPad(harness.LowOrderKey()) + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// handPoPBase is the Signature-Input inner list and the signature base of a proof signed
// by hand over sp's covered set, presenting presented.
func handPoPBase(sp popSpec, presented ed25519.PublicKey, created, expires int64) (inner, base string) {
	p := sigParams{
		Covered: sp.covered, KeyID: sp.keyID,
		Created: created, Expires: expires, Nonce: sp.nonce, Tag: sp.tag,
	}
	inner = innerWithAlg(p, sp.alg)
	lines := make([]string, 0, len(sp.covered)+1)
	for _, c := range sp.covered {
		switch {
		case c.Name == "@method":
			lines = append(lines, `"@method": GET`)
		case c.Name == "@target-uri":
			lines = append(lines, `"@target-uri": `+sp.url)
		case c.Name == "@authority":
			lines = append(lines, `"@authority": cdn.example`)
		case c.Name == "x-fora-agent-key":
			lines = append(lines, `"x-fora-agent-key": `+b64urlNoPad(presented))
		case len(c.Params) == 0:
			lines = append(lines, `"signature-agent": `+sp.signatureAgent)
		default:
			lines = append(lines, renderComponent(c)+": "+sp.memberValue())
		}
	}
	return inner, strings.Join(append(lines, `"@signature-params": `+inner), "\n")
}

// popSignatureHeaders are the Signature-Input and Signature values of one proof.
func popSignatureHeaders(inner string, raw []byte) (sigInput, sig string) {
	return popLabel + "=" + inner, popLabel + "=:" + base64.StdEncoding.EncodeToString(raw) + ":"
}

// handSignedAgentHeader is the Signature-Agent header a hand-signed proof carries:
// sp.signatureAgent when set, none for "-", else the one member sig1=<member>.
func (sp popSpec) handSignedAgentHeader() string {
	switch sp.signatureAgent {
	case "":
		return popLabel + "=" + sp.memberValue()
	case "-":
		return ""
	default:
		return sp.signatureAgent
	}
}

// memberValue is the serialized Signature-Agent member value a hand-signed proof
// carries and covers: the member field when set, else the quoted directory.
func (sp popSpec) memberValue() string {
	if sp.member != "" {
		return sp.member
	}
	return `"` + sp.directory + `"`
}

func buildPopVectors(t *testing.T) []popVector {
	t.Helper()
	const (
		created   = int64(1_700_000_000)
		expires   = int64(1_700_000_300)
		freshNow  = int64(1_700_000_100)
		staleNow  = int64(1_700_000_400) // after expires
		directory = "https://agent.example"
		nonce     = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-Pw"
	)
	agentSeed := fixedSeed(0x33)
	_, agentPub := harness.KeyFromSeedBytes(agentSeed).Pair()
	agentTP, err := Thumbprint(agentPub)
	if err != nil {
		t.Fatal(err)
	}
	// The agent_id lives in the URL query (agent_id=<thumbprint>); the edge
	// @target-uri is the full URL including that param, so the signer signs the
	// same string the verifier reconstructs.
	url := popURL(agentTP)
	member := signatureAgentComponent(popLabel)
	wbaCovered := []CoveredComponent{{Name: "@method"}, {Name: "@target-uri"}, member}
	base := popSpec{url: url, seed: agentSeed, keyID: agentTP, directory: directory, nonce: nonce, now: freshNow}
	specs := slices.Concat(
		popProfileSpecs(base, wbaCovered, staleNow),
		wba01PopSpecs(base, wbaCovered),
		popLimitSpecs(base, wbaCovered, created),
	)
	out := make([]popVector, 0, len(specs))
	for _, sp := range specs {
		out = append(out, emitPopVector(t, sp, created, expires))
	}
	return out
}

// popURL is the delivery URL a proof bound to agentID fetches.
func popURL(agentID string) string {
	return "https://cdn.example/doc?agent_id=" + agentID
}

// popProfileSpecs are the delivery proofs that pin the Web Bot Auth profile: the
// signer's own proofs, the refused shapes, the legacy String form, the superset
// covered sets and the alg cases. Each is base with one edit.
func popProfileSpecs(base popSpec, wbaCovered []CoveredComponent, staleNow int64) []popSpec {
	member := signatureAgentComponent(popLabel)
	directory := base.directory
	with := func(name string, edit func(*popSpec)) popSpec {
		sp := base
		sp.name = name
		edit(&sp)
		return sp
	}
	return []popSpec{
		with("valid", func(sp *popSpec) { sp.valid = true }),
		// Verifiers do not require a nonce: WG-01 sets no nonce requirement (§5.2.3).
		with("valid_no_nonce", func(sp *popSpec) { sp.nonce = ""; sp.valid = true }),
		with("expired", func(sp *popSpec) { sp.now = staleNow }),
		// An actor presents a DIFFERENT key + a self-signature naming the agent's
		// thumbprint. Its thumbprint != agent_id, so the 3-way identity check rejects it.
		with("wrong_key_thumbprint_mismatch", func(sp *popSpec) {
			sp.seed = fixedSeed(0x44)
			sp.covered = wbaCovered
			sp.tag = WBATag
		}),
		// A proof whose presented key is of low order, and whose agent_id, keyid and URL
		// name that key's own RFC 7638 thumbprint, carries a signature the key verifies,
		// which anyone can forge. Its one fault is the key's low order: a verifier that
		// computed the thumbprint of such a key would accept it. The SDKs compute none, so
		// the key matches no agent_id.
		with("low_order_presented_key", func(sp *popSpec) {
			tp := lowOrderThumbprint()
			sp.keyID, sp.url = tp, popURL(tp)
			sp.covered, sp.tag, sp.lowOrder = wbaCovered, WBATag, true
		}),
		// The covered set the v1.0.8 proof signed, @method and @target-uri only, with
		// the Web Bot Auth tag: the one fault is the uncovered "signature-agent";key=
		// member, so it is refused for its covered set. The request carries no
		// Signature-Agent, since nothing covered names a member. A proof with no tag is
		// missing_tag.
		with("method_and_target_uri_only", func(sp *popSpec) {
			sp.covered = plainComponents("@method", "@target-uri")
			sp.tag = WBATag
			sp.signatureAgent = "-"
		}),
		with("missing_tag", func(sp *popSpec) { sp.covered = wbaCovered }),
		with("wrong_tag", func(sp *popSpec) { sp.covered = wbaCovered; sp.tag = "other" }),
		// The bare unquoted value the v1.0.8 SDKs sent, covered as plain
		// signature-agent: neither a dictionary nor a String.
		with("bare_signature_agent", func(sp *popSpec) {
			sp.covered = append(plainComponents("@method", "@target-uri"), CoveredComponent{Name: signatureAgentLower})
			sp.tag = WBATag
			sp.signatureAgent = directory
		}),
		// The legacy String form, covered as plain signature-agent: accepted on a
		// direct single-hop call, which a delivery fetch is.
		with("legacy_string_signature_agent", func(sp *popSpec) {
			sp.covered = append(plainComponents("@method", "@target-uri"), CoveredComponent{Name: signatureAgentLower})
			sp.tag = WBATag
			sp.signatureAgent = `"` + directory + `"`
			sp.valid = true
		}),
		// A member that names a plaintext origin is not a key directory.
		with("member_not_https_origin", func(sp *popSpec) {
			sp.covered = wbaCovered
			sp.tag = WBATag
			sp.directory = "http://agent.example"
		}),
		// A proof covers AT LEAST the profile's components: a Web Bot Auth library
		// that also covers @authority, or a header, makes a proof that verifies.
		with("superset_authority", func(sp *popSpec) {
			sp.covered = append(append([]CoveredComponent{}, wbaCovered...), CoveredComponent{Name: "@authority"})
			sp.tag = WBATag
			sp.valid = true
		}),
		with("superset_authority_first_and_agent_key", func(sp *popSpec) {
			sp.covered = []CoveredComponent{
				{Name: "@authority"}, {Name: "@target-uri"}, {Name: "@method"}, member, {Name: "x-fora-agent-key"},
			}
			sp.tag = WBATag
			sp.valid = true
		}),
		// The superset rule still requires every profile component.
		with("superset_without_method", func(sp *popSpec) {
			sp.covered = []CoveredComponent{{Name: "@authority"}, {Name: "@target-uri"}, member}
			sp.tag = WBATag
		}),
		// A fetch that carries no signature at all.
		with("unsigned", func(sp *popSpec) { sp.unsigned = true }),
		// A proof with no alg verifies: the key, which is Ed25519, decides the
		// algorithm. An alg that is present must name ed25519, so an empty one and
		// another algorithm are refused.
		with("valid_no_alg", func(sp *popSpec) {
			sp.covered, sp.tag, sp.alg, sp.valid = wbaCovered, WBATag, algOmitted, true
		}),
		with("empty_alg", func(sp *popSpec) { sp.covered, sp.tag, sp.alg = wbaCovered, WBATag, algEmpty }),
		with("unsupported_alg", func(sp *popSpec) { sp.covered, sp.tag, sp.alg = wbaCovered, WBATag, algOther }),
	}
}

// popLimitSpecs are the proofs that pin the limits on a proof's freshness, however the
// verifier is configured: a window of MaxAcceptedSignatureLifetime is accepted and one a
// second longer is refused, and a created that leads the verifier's clock by
// maxFutureSkew is accepted and one that leads by a second more is refused. Each is the
// same hand-signed proof with one value moved; they are signed by hand because the
// shipped signer refuses a window over its own limit.
func popLimitSpecs(base popSpec, covered []CoveredComponent, created int64) []popSpec {
	day := int64(MaxAcceptedSignatureLifetime / time.Second)
	skew := int64(maxFutureSkew / time.Second)
	mk := func(name string, valid bool, edit func(*popSpec)) popSpec {
		sp := base
		sp.name, sp.valid = name, valid
		sp.covered, sp.tag = covered, WBATag
		edit(&sp)
		return sp
	}
	return []popSpec{
		mk("window_at_ceiling", true, func(sp *popSpec) { sp.lifetime = day }),
		mk("window_over_ceiling", false, func(sp *popSpec) { sp.lifetime = day + 1 }),
		mk("created_ahead_at_skew", true, func(sp *popSpec) { sp.now = created - skew }),
		mk("created_ahead_over_skew", false, func(sp *popSpec) { sp.now = created - skew - 1 }),
	}
}

// emitPopVector signs sp (through the shipped signer, or by hand when it names a
// covered set) and records the vector.
func emitPopVector(t *testing.T, sp popSpec, created, expires int64) popVector {
	t.Helper()
	priv, _ := harness.KeyFromSeedBytes(sp.seed).Pair()
	if sp.lifetime != 0 {
		expires = created + sp.lifetime
	}
	presented, seedHex := priv.Public().(ed25519.PublicKey), hex.EncodeToString(sp.seed)
	var sigInput, sig, agentHeader string
	switch {
	case sp.unsigned:
		// Nothing but the presented key.
	case sp.lowOrder:
		// No key signs the forgery, so the row names no signer's seed.
		presented, seedHex = harness.LowOrderKey(), ""
		sigInput, sig = forgedLowOrderPoP(t, sp, created, expires)
		agentHeader = sp.handSignedAgentHeader()
	case sp.covered == nil:
		b := signEdgePoP(t, priv, sp, created, expires)
		sigInput, sig, agentHeader = b.SignatureInput, b.Signature, b.SignatureAgent
	default:
		sigInput, sig = signEdgePoPByHand(priv, sp, created, expires)
		agentHeader = sp.handSignedAgentHeader()
	}
	v := popVector{
		Name: sp.name, Method: http.MethodGet, URL: sp.url, AgentID: sp.keyID,
		PresentedKeyB64URL: b64urlNoPad(presented), SignerSeedHex: seedHex,
		AgentDirectory: sp.directory, Nonce: sp.nonce, SignatureAgent: agentHeader,
		SignatureInput: sigInput, Signature: sig, NowUnix: sp.now,
	}
	v.Outcome, v.ExpectedAcceptSignature, v.ExpectedKeyDirectory = popOracle(t, v)
	if (v.Outcome == vectorio.Accepted) != sp.valid {
		t.Fatalf("%s: the oracle answered %q, want valid=%v", vectorio.PopPointer(sp.name), v.Outcome, sp.valid)
	}
	return v
}

// popOracle runs the REAL Go VerifyAgentBinding over a pop vector, returning its
// outcome ("accepted", or "refused:" and the PoPFailure token), the refusal's
// Accept-Signature value, and the key directory URL an accepted proof names.
func popOracle(t *testing.T, v popVector) (outcome, accept, keyDirectory string) {
	t.Helper()
	h := http.Header{}
	h.Set(AgentKeyHeader, v.PresentedKeyB64URL)
	for name, value := range map[string]string{
		SignatureAgentHeader: v.SignatureAgent, "Signature-Input": v.SignatureInput, "Signature": v.Signature,
	} {
		if value != "" {
			h.Set(name, value)
		}
	}
	got, err := VerifyAgentBinding(v.Method, v.URL, h, v.AgentID, PoPVerifyOptions{Now: time.Unix(v.NowUnix, 0)})
	if err == nil {
		return vectorio.Accepted, "", got.KeyDirectory
	}
	var perr *PoPError
	if !errors.As(err, &perr) {
		t.Fatalf("%s: not a PoPError: %v", vectorio.PopPointer(v.Name), err)
	}
	return vectorio.OutcomeOf(t, vectorio.PopPointer(v.Name), err, RefusalReason), perr.AcceptSignature, ""
}

// wba01PopSpecs are the WG-01 Signature-Agent cases of a delivery proof, each
// signed by hand with the member as it appears on the wire, so a refusal comes
// from the member rule and never from the Ed25519 check: the bare origin, which a
// verifier completes to the well-known URL, a member that carries a parameter,
// which is ignored, and every other URL, which is refused.
func wba01PopSpecs(base popSpec, covered []CoveredComponent) []popSpec {
	const origin = "https://agent.example"
	wellKnown := wbadir.URL(origin)
	mk := func(name, directory, member string, valid bool) popSpec {
		sp := base
		sp.name, sp.directory, sp.member, sp.valid = name, directory, member, valid
		sp.covered, sp.tag = covered, WBATag
		return sp
	}
	return []popSpec{
		mk("bare_origin_completed", origin, "", true),
		mk("member_with_parameter", wellKnown, `"`+wellKnown+`";type=directory`, false),
		mk("member_other_path", origin+"/jwks.json", "", false),
		mk("member_query", wellKnown+"?v=1", "", false),
		mk("member_fragment", wellKnown+"#k", "", false),
		mk("member_http_well_known_url", wbadir.URL("http://agent.example"), "", false),
	}
}
