package helpers

// The two forms a multi-signature chain's hops write their Signature-Agent members
// in, and the refused chains emitted in each.

import (
	"net/http"
	"strings"
	"testing"
)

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
	// the form every SDK signer sends.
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
// check is pinned behind the member every SDK signer sends.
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
