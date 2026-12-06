package helpers

// The two Signature-Agent member forms the multisig emitter signs its chains in: the
// well-known key directory URL the Go signers send, and the bare origin SDK v1.2 and
// earlier sent, which every FORA verifier still completes to that URL; and the
// refused chains emitted in each form. The shipped signers complete an origin, so a
// hop in the origin form is signed by hand, through sigParams, like every other form
// the shipped signer does not make.

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// signHopInOriginForm appends h's signature by hand, with the covered set and
// parameters AppendSignature would use, and its member written as the bare origin
// sig<N>="https://<host>".
func signHopInOriginForm(t *testing.T, req *http.Request, body []byte, h hopSpec) multisigHop {
	t.Helper()
	if req.Header.Get("Content-Digest") == "" {
		req.Header.Set("Content-Digest", ContentDigest(body))
	}
	bindAuthorization(req)
	signer, err := NewEd25519SignerFromSeed(h.keyID(t), fixedSeed(h.seedByte))
	if err != nil {
		t.Fatal(err)
	}
	prev, hasPrev, err := signatureToCover(req.Header, h.cover)
	if err != nil {
		t.Fatalf("cover previous: %v", err)
	}
	label := nextFreeLabel(req.Header)
	addSignatureAgentMember(req.Header, signatureAgentMember(label, h.directory))
	p := requestSigParams(req, label, signer, SignOptions{Created: msCreated, Expires: msExpires, Nonce: h.nonce})
	if hasPrev {
		p.Covered = coverEarlier(p.Covered, prev)
	}
	if err := signWithParams(context.Background(), req, p, signer, sigWriteAppend); err != nil {
		t.Fatalf("sign %s by hand: %v", label, err)
	}
	return h.record(t)
}

// inOriginForm makes h sign its member as its bare origin, sig<N>="https://<host>",
// the form SDK v1.2 and earlier sent and every FORA verifier completes to the
// well-known key directory URL. The SDK signer now writes the URL, so such a hop is
// signed through signHopInOriginForm. A negative row signed this way is refused for the
// check it tests by a reader of either form, so the Python and TypeScript replays
// reach that check before their readers move to WG-01.
func (h hopSpec) inOriginForm() hopSpec {
	h.originForm = true
	return h
}

// signHopsInOriginForm is signHopsOn with every hop in the origin form.
func signHopsInOriginForm(t *testing.T, req *http.Request, body []byte, hops []hopSpec) []multisigHop {
	t.Helper()
	origin := make([]hopSpec, len(hops))
	for i, h := range hops {
		origin[i] = h.inOriginForm()
	}
	return signHopsOn(t, req, body, origin)
}

// memberForm is one way a chain's hops write their Signature-Agent members: the
// suffix its rows carry, the hop signer, and the member value a hand-signed hop
// writes for an origin.
type memberForm struct {
	suffix   string
	signHops func(t *testing.T, req *http.Request, body []byte, hops []hopSpec) []multisigHop
	member   func(origin string) string
	// statesOutcome marks the form whose rows were added for WG-01.
	statesOutcome bool
}

var (
	// originMembers writes each member as its bare origin (hopSpec.inOriginForm).
	originMembers = memberForm{signHops: signHopsInOriginForm, member: func(o string) string { return o }}
	// keyDirectoryMembers writes each member as the well-known key directory URL,
	// the form the Go signers send.
	keyDirectoryMembers = memberForm{
		suffix: "_key_directory_url", signHops: signHopsOn, member: keyDirectoryURL, statesOutcome: true,
	}
)

// memberFormNegatives are the refused chains whose check sits past the member
// rule: sig1's bytes corrupted (independent, and under a covering sig2), sig2's
// member repointed at another directory after signing, a broker signature that
// covers the AGENT's member (resolved in the agent's directory, where the broker's
// key is not published), and a chain signed over an EMPTY Authorization that is
// then missing it, or carries a second line beside it in another spelling. Each is
// emitted in both member forms: over bare origins, so a reader that has not moved
// to WG-01 reaches the check each row tests, and over the well-known URL, so the
// check is pinned behind the member the Go signers send.
func memberFormNegatives(t *testing.T, body []byte, agent, broker hopSpec, form memberForm) []multisigChainVector {
	t.Helper()
	sign := func(name string, authorization string, hops ...hopSpec) multisigChainVector {
		req := msRequest(t, []string{authorization})
		recs := form.signHops(t, req, body, hops)
		v := mkMultisigVector(name+form.suffix, req, recs, body, 0)
		v.statesOutcome = form.statesOutcome
		return v
	}
	coveringBroker := broker
	coveringBroker.cover = true
	tamperedIndep := sign("tampered_first_independent", msAuth, agent, broker)
	tamperedIndep.Signature = CorruptFirstMemberForTest(tamperedIndep.Signature)
	tamperedCov := sign("tampered_first_covered", msAuth, agent, coveringBroker)
	tamperedCov.Signature = CorruptFirstMemberForTest(tamperedCov.Signature)
	repointed := sign("repointed_second_member", msAuth, agent, broker)
	repointed.SignatureAgent = strings.Replace(repointed.SignatureAgent, broker.directory, "https://evil.example", 1)
	absent := sign("absent_authorization_two", "", agent, coveringBroker)
	absent.OmitHeaders = []string{"Authorization"}
	dup := sign("duplicate_authorization_two", "", agent, coveringBroker)
	dup.ExtraHeaders = map[string]string{"Authorization": "Bearer unsigned-token"}

	req := msRequest(t, []string{msAuth})
	recs := form.signHops(t, req, body, []hopSpec{agent})
	covered := append(plainComponents(requiredCoveredComponents...), signatureAgentComponent("sig1"))
	recs = append(recs, signHopByHand(t, req, handHop{
		signer: broker, label: "sig2", covered: covered,
		memberHeader: signatureAgentMember("sig2", form.member(broker.directory)),
	}))
	wrong := mkMultisigVector("wrong_directory_member"+form.suffix, req, recs, body, 0)
	wrong.statesOutcome = form.statesOutcome
	return []multisigChainVector{tamperedIndep, tamperedCov, repointed, wrong, absent, dup}
}
