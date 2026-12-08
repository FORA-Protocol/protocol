package helpers

import (
	"crypto/ed25519"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// negMember is the Signature-Agent dictionary the hand-signed forms name.
const negMember = `sig1="` + negAgent + `"`

// negFixture is the key and the one valid request the negative cases are made from.
type negFixture struct {
	t    *testing.T
	seed []byte
	base negRequest
}

// vectorFrom builds a vector carrying r's (valid) artifacts; each case then overrides
// the field it mutates.
func (f negFixture) vectorFrom(r negRequest, name string, now int64) verifyRequestNegVector {
	return verifyRequestNegVector{verifyRequestRow: negRow(name, r, seedPublicB64(f.seed), now)}
}

// vector is vectorFrom over the base request.
func (f negFixture) vector(name string, now int64) verifyRequestNegVector {
	return f.vectorFrom(f.base, name, now)
}

// buildVerifyRequestNegVectors emits the SINGLE-SIG negative-verify corpus the
// TS/py server-verify suites consume. Each case is a real signature, made by the
// Go signer or by hand for a form the signer refuses, then mutated, and each
// recorded outcome and expected_accept_signature is taken from the REAL Go
// verify path, never hand-authored.
func buildVerifyRequestNegVectors(t *testing.T) []verifyRequestNegVector {
	t.Helper()
	seed := fixedSeed(0x77)
	f := negFixture{t: t, seed: seed, base: signNegBase(t, seed)}
	// The order here is the corpus order.
	out := slices.Concat(
		f.mutated(), f.emptyAuthorization(), f.refusedForms(), f.unsignedAndAlg(), f.lifetime(), f.createdAhead(),
	)
	// Derive the expectations from the REAL Go verify path — never hand-author them.
	for i := range out {
		assertExtraHeaderSpelling(t, out[i].Name, out[i].ExtraHeaders)
		reason, accept, _ := oracleNegOutcome(t, out[i])
		out[i].Outcome, out[i].ExpectedAcceptSignature = vectorio.Outcome(reason), accept
		if reason == "" {
			t.Fatalf("neg vector %s: the oracle accepted it", out[i].Name)
		}
	}
	return out
}

// lifetime is a request whose window is a second over MaxAcceptedSignatureLifetime. It is
// refused whatever the verifier's own options say, and signed by hand because the shipped
// signer refuses a window over its own limit.
func (f negFixture) lifetime() []verifyRequestNegVector {
	f.t.Helper()
	over := f.vectorFrom(signNegByHand(f.t, f.seed, negMember, func(p *sigParams) {
		p.Expires = p.Created + int64(MaxAcceptedSignatureLifetime/time.Second) + 1
	}), "neg_lifetime_over_ceiling", negFreshNow)
	return []verifyRequestNegVector{over}
}

// createdAhead is the base request judged at a clock where its created leads by a second
// more than maxFutureSkew. It is refused whatever the verifier's own options say; the
// accept corpus holds the edge itself (accept_created_ahead_at_skew).
func (f negFixture) createdAhead() []verifyRequestNegVector {
	f.t.Helper()
	return []verifyRequestNegVector{f.vector("neg_created_ahead_over_skew", negAheadNow-1)}
}

// mutated are valid signatures changed after signing, or judged under another input.
func (f negFixture) mutated() []verifyRequestNegVector {
	f.t.Helper()
	badSig := f.vector("neg_bad_sig", negFreshNow)
	badSig.Signature = corruptSignatureLastByte(f.base.sig)

	// The base request is valid; presented twice the second trips the replay store.
	replay := f.vector("neg_replay", negFreshNow)
	replay.Replay = true

	expired := f.vector("neg_expired", negStaleNow)

	// The resolver serves a DIFFERENT key (f.seed 0x78) for the keyid.
	wrongKey := f.vector("neg_wrong_key", negFreshNow)
	wrongKey.ResolverPubkeyB64URL = seedPublicB64(fixedSeed(0x78))

	tampered := f.vector("neg_tampered_authorization", negFreshNow)
	tampered.Authorization = f.base.authorization + "-tampered"

	// The covered Signature-Agent member repointed at another directory after
	// signing: the signature no longer verifies.
	repointed := f.vector("neg_repointed_signature_agent", negFreshNow)
	repointed.SignatureAgent = `sig1="https://evil.example"`

	// A validly-signed request that ALSO carries X-Entitlement-Token WITHOUT the
	// signature covering it: the claim is unsigned, so it is refused, and the
	// refusal asks for the header to be covered.
	entitlement := f.vector("neg_entitlement_uncovered", negFreshNow)
	entitlement.Entitlement = "jwt:demo-unsigned-entitlement-token"
	return []verifyRequestNegVector{
		badSig, replay, expired, wrongKey, tampered, repointed, entitlement,
	}
}

// emptyAuthorization are requests signed over an empty Authorization, then changed.
func (f negFixture) emptyAuthorization() []verifyRequestNegVector {
	f.t.Helper()
	// Signed over an EMPTY Authorization, which is load-bearing: omitting a header
	// bound non-empty is refused whichever way a port reads it, while omitting one
	// bound empty is refused only by a port that tells absent from empty.
	emptyBase := signNegBaseWith(f.t, f.seed, "")
	mkEmpty := func(name string) verifyRequestNegVector { return f.vectorFrom(emptyBase, name, negFreshNow) }
	absentAuthz := mkEmpty("neg_absent_authorization")
	absentAuthz.OmitHeaders = []string{"Authorization"}
	absentAgent := mkEmpty("neg_absent_signature_agent")
	absentAgent.OmitHeaders = []string{SignatureAgentHeader}

	// A SECOND Authorization field line beside the signed one, under a different
	// spelling: both lines join before the base is rebuilt, so the covered value
	// changes and the request is refused.
	dupAuthz := mkEmpty("neg_duplicate_authorization")
	dupAuthz.ExtraHeaders = map[string]string{"Authorization": "Bearer unsigned-token"}

	// The entitlement header carried TWICE, an empty line ahead of a real token, on
	// a signature that does not cover it. Joining makes the value non-empty, so the
	// coverage rule fires. The EMPTY value sits under the capitalised spelling,
	// which sorts first, so it is the first line a port replays.
	shadowedEntitlement := mkEmpty("neg_shadowed_entitlement")
	shadowedEntitlement.ExtraHeaders = map[string]string{
		"X-Entitlement-Token": "",
		"x-entitlement-token": "jwt:unsigned-capability-token",
	}
	return []verifyRequestNegVector{
		shadowedEntitlement, absentAuthz, absentAgent, dupAuthz,
	}
}

// refusedForms are the forms the profile refuses.
func (f negFixture) refusedForms() []verifyRequestNegVector {
	f.t.Helper()
	// The forms the profile refuses, signed by hand because the signer will not.
	noTag := f.vectorFrom(
		signNegByHand(f.t, f.seed, negMember, func(p *sigParams) { p.Tag = "" }),
		"neg_missing_tag",
		negFreshNow,
	)
	wrongTag := f.vectorFrom(
		signNegByHand(f.t, f.seed, negMember, func(p *sigParams) { p.Tag = "other-tag" }),
		"neg_wrong_tag",
		negFreshNow,
	)
	plainAgent := func(p *sigParams) {
		p.Covered = append(plainComponents(requiredCoveredComponents...), CoveredComponent{Name: signatureAgentLower})
	}
	// The v1.0.8 form: an unquoted URL covered as plain signature-agent.
	bare := f.vectorFrom(signNegByHand(f.t, f.seed, negAgent, plainAgent), "neg_bare_signature_agent", negFreshNow)
	// The signature covers member sig1, which the dictionary does not carry.
	noMember := f.vectorFrom(signNegByHand(f.t, f.seed, negMember, func(*sigParams) {}),
		"neg_signature_agent_member_absent", negFreshNow)
	noMember.SignatureAgent = `agent2="` + negAgent + `"`
	typeOther := f.vectorFrom(signNegByHand(f.t, f.seed, negMember+`;type="jwks"`, func(*sigParams) {}),
		"neg_signature_agent_type_not_directory", negFreshNow)
	notOrigin := f.vectorFrom(signNegByHand(f.t, f.seed, `sig1="http://agent.example"`, func(*sigParams) {}),
		"neg_signature_agent_not_https_origin", negFreshNow)
	withPath := f.vectorFrom(signNegByHand(f.t, f.seed, `sig1="https://agent.example/keys"`, func(*sigParams) {}),
		"neg_signature_agent_not_an_origin", negFreshNow)
	// A signature that omits authorization, a FORA RPC component.
	noAuthz := f.vectorFrom(signNegByHand(f.t, f.seed, negMember, func(p *sigParams) {
		p.Covered = append(plainComponents("@method", "@target-uri", "content-digest"), signatureAgentComponent("sig1"))
	}), "neg_missing_fora_component", negFreshNow)
	return []verifyRequestNegVector{
		noTag, wrongTag, bare, noMember, typeOther, notOrigin, withPath, noAuthz,
	}
}

// unsignedAndAlg are a request with no signature and the refused alg values.
func (f negFixture) unsignedAndAlg() []verifyRequestNegVector {
	f.t.Helper()
	// No signature at all.
	unsigned := f.vector("neg_unsigned", negFreshNow)
	unsigned.OmitHeaders = []string{"Signature-Input", "Signature"}
	// An alg that is present must name ed25519: another algorithm is refused, and
	// so is an empty alg, which names nothing.
	otherAlg := f.vectorFrom(signNegByHandAlg(f.t, f.seed, negMember, algOther), "neg_unsupported_alg", negFreshNow)
	emptyAlg := f.vectorFrom(signNegByHandAlg(f.t, f.seed, negMember, algEmpty), "neg_empty_alg", negFreshNow)
	return []verifyRequestNegVector{
		unsigned, otherAlg, emptyAlg,
	}
}

// buildVerifyRequestAcceptVectors emits the forms a FORA verifier must ACCEPT
// although the shipped signer never makes them, because WG-01 permits them and
// other Web Bot Auth signers send them: the legacy String Signature-Agent on a
// single-signature request, a member key that differs from the label, no nonce, a
// foreign parameter order, and no alg. It also holds the edges of the limits no
// option relaxes: a window of exactly MaxAcceptedSignatureLifetime, and a created
// that leads the verifier's clock by exactly maxFutureSkew. Same shape as the
// negative corpus, with outcome "accepted".
func buildVerifyRequestAcceptVectors(t *testing.T) []verifyRequestNegVector {
	t.Helper()
	seed := fixedSeed(0x77)
	pubB64 := seedPublicB64(seed)
	mkAt := func(name string, r negRequest, now int64) verifyRequestNegVector {
		return verifyRequestNegVector{verifyRequestRow: negRow(name, r, pubB64, now), Outcome: vectorio.Accepted}
	}
	mk := func(name string, r negRequest) verifyRequestNegVector { return mkAt(name, r, negFreshNow) }
	out := []verifyRequestNegVector{
		mk("accept_signed_by_the_sdk", signNegBase(t, seed)),
		mk("accept_legacy_string_signature_agent", signNegByHand(t, seed, `"`+negAgent+`"`, func(p *sigParams) {
			p.Covered = append(
				plainComponents(requiredCoveredComponents...),
				CoveredComponent{Name: signatureAgentLower},
			)
		})),
		mk("accept_member_key_differs_from_label", signNegByHand(t, seed, `agent="`+negAgent+`"`, func(p *sigParams) {
			p.Covered = append(plainComponents(requiredCoveredComponents...), signatureAgentComponent("agent"))
		})),
		mk("accept_no_nonce", signNegByHand(t, seed, negMember, func(p *sigParams) { p.Nonce = "" })),
		mk(
			"accept_other_members_beside",
			signNegByHand(t, seed, `other="https://other.example", `+negMember, func(*sigParams) {}),
		),
		mk(
			"accept_nonce_of_other_length",
			signNegByHand(t, seed, negMember, func(p *sigParams) { p.Nonce = "AAECAwQFBgcICQoLDA0ODw" }),
		),
		mk("accept_no_alg", signNegByHandAlg(t, seed, negMember, algOmitted)),
		mk("accept_lifetime_at_ceiling", signNegByHand(t, seed, negMember, func(p *sigParams) {
			p.Expires = p.Created + int64(MaxAcceptedSignatureLifetime/time.Second)
		})),
		mkAt("accept_created_ahead_at_skew", signNegBase(t, seed), negAheadNow),
	}
	for i := range out {
		reason, accept, dir := oracleNegOutcome(t, out[i])
		if reason != "" || accept != "" {
			t.Fatalf("accept vector %s: the oracle refused it: %q", out[i].Name, reason)
		}
		out[i].ExpectedSignatureAgent = dir
	}
	return out
}

// baseVectorHeaderNames are the field names a replay writes into its header bag from
// the vector's own scalar columns, lowercased — the entries an extra line has to land
// BESIDE rather than replace.
var baseVectorHeaderNames = map[string]bool{
	"content-digest": true, "signature-input": true, "signature": true,
	"authorization": true, signatureAgentLower: true,
}

// assertExtraHeaderSpelling enforces the rule the ExtraHeaders doc states, which is
// otherwise only a comment: an extra line duplicating a name the replay already wrote
// from a scalar column MUST be spelled in a different case, or a replay's map would
// overwrite the base entry instead of adding a second field line.
func assertExtraHeaderSpelling(t *testing.T, name string, extra map[string]string) {
	t.Helper()
	for key := range extra {
		lower := strings.ToLower(key)
		if !baseVectorHeaderNames[lower] {
			continue
		}
		if key == lower {
			t.Fatalf("vector %s: extra header %q duplicates a base header name in the SAME "+
				"spelling — a replay's map would overwrite the base entry instead of adding "+
				"a second field line, and the case would assert nothing", name, key)
		}
	}
}

// oracleNegOutcome runs the emitted vector through the REAL Go verify path and
// returns the reason token, the Accept-Signature value and, for an accepted
// request, the directory — so the expectations are authoritative.
func oracleNegOutcome(t *testing.T, v verifyRequestNegVector) (reason, accept, directory string) {
	t.Helper()
	resolverPub := resolverPubOf(t, v.verifyRequestRow)
	var seen map[string]bool
	if v.Replay {
		seen = map[string]bool{}
		_, _, _ = verifyNegOutcome(t, v, resolverPub, seen) // first presentation records the nonce
	}
	return verifyNegOutcome(t, v, resolverPub, seen)
}

func resolverPubOf(t *testing.T, v verifyRequestRow) ed25519.PublicKey {
	t.Helper()
	if v.ResolverPubkeyB64URL == "" {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(v.ResolverPubkeyB64URL)
	if err != nil {
		t.Fatalf("%s: decode resolver pub: %v", v.Name, err)
	}
	return ed25519.PublicKey(raw)
}

// corruptSignatureLastByte decodes the `sig1=:<b64>:` value, flips the final byte,
// and re-encodes — a minimal, deterministic mutation that fails the Ed25519 check
// while keeping the wire form well-formed (so the rejection is a signature failure,
// not a parse failure).
func corruptSignatureLastByte(sig string) string {
	i := strings.IndexByte(sig, ':')
	j := strings.LastIndexByte(sig, ':')
	if i < 0 || j <= i {
		return sig
	}
	label := sig[:i]
	raw, err := base64.StdEncoding.DecodeString(sig[i+1 : j])
	if err != nil || len(raw) == 0 {
		return sig
	}
	raw[len(raw)-1] ^= 0x01
	return label + ":" + base64.StdEncoding.EncodeToString(raw) + ":"
}

// verifyNegVectorOutcome asserts each emitted vector reaches the recorded outcome
// through the REAL Go verify path — the self-consistency guard that makes the
// expectations authoritative rather than hand-authored.
func verifyNegVectorOutcome(t *testing.T, v verifyRequestNegVector) {
	t.Helper()
	resolverPub := resolverPubOf(t, v.verifyRequestRow)
	var seen map[string]bool
	if v.Replay {
		seen = map[string]bool{}
		// First presentation must be accepted (empty reason), recording the nonce.
		if got, _, _ := verifyNegOutcome(t, v, resolverPub, seen); got != "" {
			t.Fatalf("%s: first presentation unexpectedly rejected: %q", v.Name, got)
		}
	}
	reason, accept, dir := verifyNegOutcome(t, v, resolverPub, seen)
	if vectorio.Outcome(reason) != v.Outcome || accept != v.ExpectedAcceptSignature || dir != v.ExpectedSignatureAgent {
		t.Fatalf("vector %s: oracle (%q, %q, %q), recorded (%q, %q, %q)", v.Name,
			vectorio.Outcome(reason), accept, dir, v.Outcome, v.ExpectedAcceptSignature, v.ExpectedSignatureAgent)
	}
}

// verifySignRequestVector round-trips a sign-request vector through the REAL Go
// VerifyRequest at a pinned `now` inside the window, so any divergence surfaces
// in the Go drift gate rather than in a port.
func verifySignRequestVector(t *testing.T, v signRequestVector) {
	t.Helper()
	pubBytes, err := base64.RawURLEncoding.DecodeString(v.PubkeyB64URL)
	if err != nil {
		t.Fatalf("%s: decode pub: %v", v.Name, err)
	}
	req, body := vectorRequest(t, v.Name, v.Method, v.URL, v.BodyHex)
	for name, values := range v.EmittedHeaders {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	now := time.Unix((v.Created+v.Expires)/2, 0)
	vr, err := VerifyRequest(req, body, ed25519.PublicKey(pubBytes), VerifyOptions{Now: now})
	if err != nil {
		t.Fatalf("sign-request vector %s: oracle VerifyRequest rejected a self-signed vector: %v", v.Name, err)
	}
	if vr.SignatureAgent != v.SignatureAgent {
		t.Fatalf(
			"sign-request vector %s: verified directory %q, signed as %q",
			v.Name,
			vr.SignatureAgent,
			v.SignatureAgent,
		)
	}
}
