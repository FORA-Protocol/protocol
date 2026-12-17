package helpers

// The row groups of the multi-signature corpus (gen_multisig_vectors_test.go): the
// accepted chains, the budget and coverage refusals, the forms and headers a chain is
// refused for, and the chains that pin the limits no option relaxes.

import (
	"fmt"
	"strings"
	"time"
)

// acceptedChains are the chains the verifier accepts.
func (m msFixture) acceptedChains() []multisigChainVector {
	m.t.Helper()
	out := make([]multisigChainVector, 0, 8)
	// Two signatures that do not cover each other, each resolved in its own
	// directory: the shape FORA's own legs never produce but WG-01 permits (§5.2.2).
	out = append(out, m.signed("positive_independent_two", 0, m.agent, m.broker))
	// A forwarder covering the signature before it, completely.
	out = append(out, m.signed("positive_covering_two", 0, m.agent, covering(m.broker)))
	out = append(out, m.signed("positive_covering_three", 0, m.agent, covering(m.broker), covering(m.relay)))
	// The same with the 64-byte nonces the transports emit.
	agentN, brokerN := m.agent, covering(m.broker)
	agentN.nonce, brokerN.nonce = nonce64A, nonce64B
	out = append(out, m.signed("positive_covering_two_nonce", 0, agentN, brokerN))
	// A covering pair over bare-origin members, which every FORA verifier completes
	// to the well-known URL and a WG-00 reader verifies too, so a port that has not
	// moved to WG-01 still exercises the per-signature checks over an accepted chain.
	originPair := m.signed(
		"positive_covering_two_origin_form",
		0,
		m.agent.inOriginForm(),
		covering(m.broker).inOriginForm(),
	)
	out = append(out, originPair)
	// The controls of the refused chains past the member rule (memberFormNegatives)
	// that no chain above is: an independent pair in the origin form, and a covering
	// pair signed over an EMPTY Authorization in both member forms.
	out = append(out,
		m.signed("positive_independent_two_origin_form", 0, m.agent.inOriginForm(), m.broker.inOriginForm()),
		m.signedOver("positive_covering_two_empty_authorization", "", 0, m.agent, covering(m.broker)),
		m.signedOver("positive_covering_two_empty_authorization_origin_form", "", 0,
			m.agent.inOriginForm(), covering(m.broker).inOriginForm()),
	)
	return out
}

// budgetAndCoverageRefusals are over-budget chains, built with their fault, and covered
// signatures moved or removed. The moved and the removed one are derived from their
// accepted control, and the derivations are returned with them.
func (m msFixture) budgetAndCoverageRefusals() ([]multisigChainVector, []tamperDerivation) {
	m.t.Helper()
	out := make([]multisigChainVector, 0, 4)
	// Three valid signatures under a budget of two: refused before any crypto,
	// whether or not they cover each other.
	out = append(out,
		m.withoutControl(m.signed("hop_budget_three_independent_over_two", 2, m.agent, m.broker, m.relay)),
		m.withoutControl(m.signed("hop_budget_three_covering_over_two", 2,
			m.agent, covering(m.broker), covering(m.relay))),
	)

	// A covering pair with its order swapped: sig2 now covers a signature that
	// appears after it.
	signatures := []string{"signature_input", "signature"}
	reordered, reorderedFrom := m.derive("broken_coverage_reordered", "positive_covering_two", signatures,
		func(v *multisigChainVector) {
			v.SignatureInput = msSwapTwoMembers(v.SignatureInput)
			v.Signature = msSwapTwoMembers(v.Signature)
		})
	// The covered signature stripped: sig2 covers a label that is not on the request.
	stripped, strippedFrom := m.derive("broken_coverage_stripped", "positive_covering_two", signatures,
		func(v *multisigChainVector) {
			v.SignatureInput = msDropMember(v.SignatureInput, "sig1")
			v.Signature = msDropMember(v.Signature, "sig1")
		})
	return append(out, reordered, stripped), []tamperDerivation{reorderedFrom, strippedFrom}
}

// partialCoverage is a second signature covering only the components of sig1 given,
// beside its own: a chain built with its fault.
func (m msFixture) partialCoverage(name string, ofFirst ...CoveredComponent) multisigChainVector {
	m.t.Helper()
	req := msRequest(m.t, []string{msAuth})
	recs := signHopsOn(m.t, req, m.body, []hopSpec{m.agent})
	recs = append(recs, signHopByHand(m.t, req, handHop{
		signer: m.broker, label: "sig2", covered: append(coveredFor("sig2"), ofFirst...),
		memberHeader: signatureAgentMember("sig2", m.broker.directory),
	}))
	return m.withoutControl(mkMultisigVector(name, req, recs, m.body, 0))
}

// The legacy String form cannot name two directories: refused on a request
// carrying two signatures. The one fault is the form: the broker key that makes
// sig2 is published in the directory the String names, the agent's, so each
// signature's key is found wherever the String is read as naming it.
func (m msFixture) legacyFormOnTwoSignatures() multisigChainVector {
	m.t.Helper()
	req := msRequest(m.t, []string{msAuth})
	req.Header.Set("Content-Digest", ContentDigest(m.body))
	req.Header.Set(SignatureAgentHeader, `"`+m.agent.directory+`"`)
	legacy := append(plainComponents(requiredCoveredComponents...), CoveredComponent{Name: signatureAgentLower})
	brokerInAgentDirectory := hopSpec{seedByte: m.broker.seedByte, directory: m.agent.directory}
	recs := []multisigHop{
		signHopByHand(m.t, req, handHop{signer: m.agent, label: "sig1", covered: legacy}),
		signHopByHand(m.t, req, handHop{signer: brokerInAgentDirectory, label: "sig2", covered: legacy}),
	}
	return m.withoutControl(mkMultisigVector("legacy_form_on_two_signatures", req, recs, m.body, 0))
}

// absentHeaderRefusals are requests that miss a header their signatures cover. The one
// whose single fault is the missing header is derived from its accepted control, and its
// derivation is returned with the rows.
func (m msFixture) absentHeaderRefusals() ([]multisigChainVector, []tamperDerivation) {
	m.t.Helper()
	// Signed over an EMPTY Authorization, then missing a covered header: refused. Bound
	// EMPTY so that only a port telling absent from empty refuses.
	// A dependency row, which ADR-002 rule 9 allows: the signatures are counted before
	// any is verified, because the budget exists to bound that work, so a request over
	// it is hop_budget even though the header every signature covers is missing. It is
	// the one row changed after signing that has no accepted control: its chain without
	// the change is over the budget too.
	absentOver := m.signedOver("absent_authorization_over_budget", "", 2, m.agent, covering(m.broker), covering(m.relay))
	absentOver.OmitHeaders = []string{"Authorization"}
	// A covering pair, in order, whose Signature-Agent header is missing: the one
	// fault is the absent header both signatures cover, so neither names a key
	// directory. Its control is signed in the origin form, which the Python and
	// TypeScript signers still write, so their re-signed headers match the row.
	absentAgent, absentAgentFrom := m.derive("absent_signature_agent_two", "positive_covering_two_origin_form",
		[]string{"omit_headers"}, func(v *multisigChainVector) { v.OmitHeaders = []string{SignatureAgentHeader} })
	return []multisigChainVector{m.withoutControl(absentOver), absentAgent}, []tamperDerivation{absentAgentFrom}
}

// headerSpellingChains are headers spelled or split another way.
func (m msFixture) headerSpellingChains() []multisigChainVector {
	m.t.Helper()
	// The same request reached through conventionally spelled header names: a pure
	// case change, which the oracle still verifies.
	canon := m.signed("canonical_case_two", 0, m.agent, covering(m.broker))
	canon.OmitHeaders = []string{"Authorization", SignatureAgentHeader}
	canon.ExtraHeaders = map[string]string{"Authorization": msAuth, SignatureAgentHeader: canon.SignatureAgent}
	// Signed over TWO Authorization field lines: the covered value is the join, so
	// only a reader that joins reconstructs the base.
	req := msRequest(m.t, []string{"Bearer first-line", "Bearer second-line"})
	recs := signHopsOn(m.t, req, m.body, []hopSpec{m.agent, covering(m.broker)})
	v := mkMultisigVector("duplicate_bound_two", req, recs, m.body, 0)
	v.ExtraHeaders = map[string]string{"Authorization": "Bearer second-line"}
	return []multisigChainVector{canon, v}
}

func chainComponent(name, label string) CoveredComponent {
	return CoveredComponent{Name: name, Params: []ComponentParam{{Key: "key", Val: label}}}
}

// --- structured-field member surgery (comma-separated, ", " join) ---

func msDropMember(raw, label string) string {
	var members []string
	for _, m := range strings.Split(raw, ", ") {
		if strings.HasPrefix(strings.TrimSpace(m), label+"=") {
			continue
		}
		members = append(members, m)
	}
	return strings.Join(members, ", ")
}

func msSwapTwoMembers(raw string) string {
	parts := strings.SplitN(raw, ", ", 2)
	if len(parts) != 2 {
		return raw
	}
	return parts[1] + ", " + parts[0]
}

// limitChains are the chains that pin the limits no option relaxes: a signature's
// lifetime may not pass MaxAcceptedSignatureLifetime, and a verifier given no hop budget
// accepts DefaultMaxSignatures signatures and refuses one more. The lifetime chains are
// signed by hand, because the shipped signer refuses a window over its own limit. Each
// refused chain is built with its fault.
func (m msFixture) limitChains() []multisigChainVector {
	m.t.Helper()
	day := int64(MaxAcceptedSignatureLifetime / time.Second)
	out := make([]multisigChainVector, 0, 4)
	out = append(out,
		m.longChain("lifetime_at_ceiling", day),
		m.withoutControl(m.longChain("lifetime_over_ceiling", day+1)),
	)
	hops := make([]hopSpec, DefaultMaxSignatures+1)
	for i := range hops {
		hops[i] = hopSpec{seedByte: byte(0xA0 + i), directory: fmt.Sprintf("https://hop%d.example", i)}.inOriginForm()
	}
	out = append(out,
		m.signed("default_budget_eight", 0, hops[:DefaultMaxSignatures]...),
		m.withoutControl(m.signed("default_budget_nine", 0, hops...)),
	)
	return out
}

// longChain is two independent signatures, each with a window of lifetime seconds.
func (m msFixture) longChain(name string, lifetime int64) multisigChainVector {
	m.t.Helper()
	req := msRequest(m.t, []string{msAuth})
	req.Header.Set("Content-Digest", ContentDigest(m.body))
	recs := make([]multisigHop, 0, 2)
	for i, signer := range []hopSpec{m.agent, m.broker} {
		label := fmt.Sprintf("sig%d", i+1)
		recs = append(recs, signHopByHand(m.t, req, handHop{
			signer: signer, label: label, covered: coveredFor(label),
			memberHeader: signatureAgentMember(label, signer.directory), lifetime: lifetime,
		}))
	}
	v := mkMultisigVector(name, req, recs, m.body, 0)
	v.Expires = msCreated + lifetime
	return v
}
