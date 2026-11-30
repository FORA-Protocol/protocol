package helpers

// The two Signature-Agent member forms the emitters sign in: the well-known key
// directory URL the Go signers send, and the bare origin SDK v1.2 and earlier sent,
// which every FORA verifier still completes to that URL; and the refused
// multi-signature chains emitted in each form.

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// signInOriginForm appends a production signature whose Signature-Agent member is
// opts.SignatureAgent written as given, sig<N>="https://<host>": the bare-origin form
// SDK v1.2 and earlier sent, which every FORA verifier still accepts and completes to
// the well-known key directory URL. The L1 signers complete an origin, so this is the
// one way the emitters make that form: AppendSignature after its option checks.
func signInOriginForm(req *http.Request, body []byte, signer Signer, opts SignOptions) error {
	if opts.Label == "" {
		opts.Label = nextFreeLabel(req.Header)
	}
	return appendChecked(context.Background(), req, body, signer, opts)
}

// inOriginForm makes h sign its member as its bare origin, sig<N>="https://<host>",
// the form SDK v1.2 and earlier sent and every FORA verifier completes to the
// well-known key directory URL. The SDK signer now writes the URL, so such a hop is
// signed through signInOriginForm. A negative row signed this way is refused for the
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
	tamperedIndep.Signature = msCorruptFirstMember(tamperedIndep.Signature)
	tamperedCov := sign("tampered_first_covered", msAuth, agent, coveringBroker)
	tamperedCov.Signature = msCorruptFirstMember(tamperedCov.Signature)
	repointed := sign("repointed_second_member", msAuth, agent, broker)
	repointed.SignatureAgent = strings.Replace(repointed.SignatureAgent, broker.directory, "https://evil.example", 1)
	absent := sign("absent_authorization_two", "", agent, coveringBroker)
	absent.OmitHeaders = []string{"Authorization"}
	dup := sign("duplicate_authorization_two", "", agent, coveringBroker)
	dup.ExtraHeaders = map[string]string{"Authorization": "Bearer unsigned-token"}

	req := msRequest(t, []string{msAuth})
	recs := form.signHops(t, req, body, []hopSpec{agent})
	covered := append(plainComponents(requiredCoveredComponents...), signatureAgentComponent("sig1"))
	recs = append(recs, signHopByHand(t, req, broker, "sig2", covered,
		signatureAgentMember("sig2", form.member(broker.directory))))
	wrong := mkMultisigVector("wrong_directory_member"+form.suffix, req, recs, body, 0)
	wrong.statesOutcome = form.statesOutcome
	return []multisigChainVector{tamperedIndep, tamperedCov, repointed, wrong, absent, dup}
}
