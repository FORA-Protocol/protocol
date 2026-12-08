package helpers

// Multi-signature golden-vector emitter (reference-implementation ADR-020 §8).
//
// The sdk/ts and sdk/python multi-signature faces assert byte-parity against this
// Go oracle: a request signed by SignRequest (sig1) and AppendSignature (sig2,
// sig3, with or without CoverPrevious) must reconstruct byte-for-byte in TS and
// Python, and every rejection must match the Go taxonomy token-for-token. Rather
// than hand-author the wire bytes, this emitter signs with the REAL Go signer and
// appender (and, for the forms they refuse, signs by hand over the same base
// builder), and DERIVES every expected outcome from the REAL
// VerifyMultisigRequestResolved.
//
// Every hop names its own key directory, and the oracle's resolver finds a key
// only under the directory it was registered with — the (directory, keyid) pair.
// A port that resolves a signature through any member but the one that signature
// covers fails the vectors.
//
// Determinism: every hop key is derived from a FIXED fixedSeed byte and the
// created/expires window is pinned, so a re-emit is byte-identical (drift-gated).

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// Shared request material for every multi-signature vector — one target, one
// body, one window — so the vectors differ only in their signatures and mutation.
const (
	msMethod  = http.MethodPost
	msURL     = "https://" + vectorio.CorpusExchangeHost + "/fora.v1.ExchangeService/ExecuteTransaction"
	msAuth    = "Bearer chain-token"
	msCreated = int64(1_700_000_000)
	msExpires = int64(1_700_000_300)
	msNow     = int64(1_700_000_100) // inside the window
)

// multisigHop records one signer so a TS/Python port can re-derive the exact
// request: it re-signs each hop under its seed and directory and byte-matches the
// emitted headers. pubkey and directory are what the port registers in its
// resolver, under the (directory, keyid) pair.
type multisigHop struct {
	KeyID        string `json:"keyid"`
	PubkeyB64URL string `json:"pubkey_b64url"`
	SeedHex      string `json:"seed_hex"`
	// Directory is the https origin the hop signs as: its Signature-Agent member.
	Directory string `json:"directory"`
	// Nonce is the RFC 9421 nonce this hop signed with; absent for none.
	Nonce string `json:"nonce,omitempty"`
	// CoverPrevious marks a hop appended with SignOptions.CoverPrevious.
	CoverPrevious bool `json:"cover_previous,omitempty"`
}

// multisigChainVector is one multi-signature case: the full wire request (every
// label in Signature-Input, Signature and Signature-Agent), the signers, and the
// outcome the REAL Go oracle reaches — the verified keyids and directories in
// header order for a positive, or, for a negative, the reject reason token
// (hop_budget / broken_chain / signature) in its outcome.
type multisigChainVector struct {
	Name string `json:"name"`
	vectorWire
	Created int64         `json:"created"`
	Expires int64         `json:"expires"`
	Hops    []multisigHop `json:"hops"`
	// MaxSignatures is the hop budget the verifier is pinned to (0 = the default budget).
	MaxSignatures int `json:"max_signatures"`
	// ExpectedKeyIDs and ExpectedDirectories are the verified signatures' keyids and
	// directories in header order (present only when verified).
	ExpectedKeyIDs      []string `json:"expected_keyids"`
	ExpectedDirectories []string `json:"expected_directories"`
	// ExpectedAcceptSignature is the Accept-Signature value the refusal carries
	// ("" for none). A refusal of a Signature-Agent form carries one, a tampered
	// or misdirected signature does not, so a replay that asserts it cannot pass
	// a tamper row on a Signature-Agent refusal.
	ExpectedAcceptSignature string `json:"expected_accept_signature,omitempty"`
	// Outcome is "accepted", or "refused:<token>" with the RejectReason token.
	Outcome string `json:"outcome"`
}

// hopSpec names a signer: its seed byte, its directory, its nonce and whether it
// covers the signature before it.
type hopSpec struct {
	seedByte  byte
	directory string
	nonce     string
	cover     bool
	// originForm writes the member as the bare origin, see inOriginForm.
	originForm bool
}

func (h hopSpec) keyID(t *testing.T) string { return seedThumbprint(t, fixedSeed(h.seedByte)) }

func (h hopSpec) record(t *testing.T) multisigHop {
	seed := fixedSeed(h.seedByte)
	return multisigHop{
		KeyID: h.keyID(t), PubkeyB64URL: seedPublicB64(seed),
		SeedHex: hex.EncodeToString(seed), Directory: h.directory, Nonce: h.nonce, CoverPrevious: h.cover,
	}
}

// msRequest is a fresh request carrying the given Authorization field lines.
func msRequest(t *testing.T, authorizationLines []string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), msMethod, msURL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	// Add, not Set: each entry is its own field line under the one covered name.
	for _, line := range authorizationLines {
		req.Header.Add("Authorization", line)
	}
	return req
}

// signHopsOn signs req with each hop: hop[0] via the REAL SignRequest and each
// later hop via the REAL AppendSignature, with its CoverPrevious option, and a hop in
// the origin form by hand (signHopInOriginForm).
func signHopsOn(t *testing.T, req *http.Request, body []byte, hops []hopSpec) []multisigHop {
	t.Helper()
	out := make([]multisigHop, 0, len(hops))
	for i, h := range hops {
		if h.originForm {
			out = append(out, signHopInOriginForm(t, req, body, h))
			continue
		}
		signer, err := NewEd25519SignerFromSeed(h.keyID(t), fixedSeed(h.seedByte))
		if err != nil {
			t.Fatalf("hop %d signer: %v", i, err)
		}
		opts := SignOptions{
			Created: msCreated, Expires: msExpires, Nonce: h.nonce, SignatureAgent: h.directory, CoverPrevious: h.cover,
		}
		if i == 0 {
			err = SignRequest(context.Background(), req, body, signer, opts)
		} else {
			err = AppendSignature(context.Background(), req, body, signer, opts)
		}
		if err != nil {
			t.Fatalf("hop %d: %v", i, err)
		}
		out = append(out, h.record(t))
	}
	return out
}

// handHop is one signature made by hand: signer signs it under label over exactly
// covered, with memberHeader (when non-empty) added to Signature-Agent first.
type handHop struct {
	signer       hopSpec
	label        string
	covered      []CoveredComponent
	memberHeader string
	// lifetime is the signature's window, expires − created; 0 means the corpus's own.
	lifetime int64
}

// signHopByHand appends the signature hop describes. It builds the signatures the
// appender refuses to make.
func signHopByHand(t *testing.T, req *http.Request, hop handHop) multisigHop {
	t.Helper()
	h := hop.signer
	signer, err := NewEd25519SignerFromSeed(h.keyID(t), fixedSeed(h.seedByte))
	if err != nil {
		t.Fatal(err)
	}
	if hop.memberHeader != "" {
		addSignatureAgentMember(req.Header, hop.memberHeader)
	}
	p := sigParams{
		Label: hop.label, Covered: hop.covered, KeyID: h.keyID(t), Alg: AlgEd25519,
		Created: msCreated, Expires: msExpires, Nonce: h.nonce, Tag: WBATag,
	}
	if hop.lifetime != 0 {
		p.Expires = msCreated + hop.lifetime
	}
	if err := signWithParams(context.Background(), req, p, signer, sigWriteAppend); err != nil {
		t.Fatalf("sign %s by hand: %v", hop.label, err)
	}
	return h.record(t)
}

// mkMultisigVector templates a vector from a signed request's wire bytes.
func mkMultisigVector(name string, req *http.Request, hops []multisigHop, body []byte, maxSig int) multisigChainVector {
	return multisigChainVector{
		Name:       name,
		vectorWire: signedWire(req, body),
		Created:    msCreated, Expires: msExpires, Hops: hops, MaxSignatures: maxSig,
	}
}

// msFixture is the body and the three signers the multi-signature cases use.
type msFixture struct {
	t                    *testing.T
	body                 []byte
	agent, broker, relay hopSpec
}

// covering returns h covering the signature before it.
func covering(h hopSpec) hopSpec {
	h.cover = true
	return h
}

// signed signs a fresh request with hops and records it under a budget of maxSig.
func (m msFixture) signed(name string, maxSig int, hops ...hopSpec) multisigChainVector {
	m.t.Helper()
	req := msRequest(m.t, []string{msAuth})
	recs := signHopsOn(m.t, req, m.body, hops)
	return mkMultisigVector(name, req, recs, m.body, maxSig)
}

// buildMultisigChainVectors emits the multi-signature corpus. Every outcome is
// DERIVED from the REAL VerifyMultisigRequestResolved via multisigOracleOutcome —
// never hand-authored.
func buildMultisigChainVectors(t *testing.T) []multisigChainVector {
	t.Helper()
	m := msFixture{
		t:      t,
		body:   []byte(`{"idempotency_key":"idem-1"}`),
		agent:  hopSpec{seedByte: 0x90, directory: "https://agent.example"},
		broker: hopSpec{seedByte: 0x91, directory: "https://broker.example"},
		relay:  hopSpec{seedByte: 0x92, directory: "https://relay.example:8443"},
	}
	// The order here is the corpus order.
	out := slices.Concat(
		m.acceptedChains(),
		m.budgetAndCoverageRefusals(),
		[]multisigChainVector{
			// Coverage of sig1's Signature member without its Signature-Input member.
			m.partialCoverage("broken_coverage_without_signature_input",
				signatureAgentComponent("sig1"), chainComponent("signature", "sig1")),
			// Coverage of sig1 that omits a component sig1 lists (sig1's own member).
			m.partialCoverage("broken_coverage_missing_component",
				chainComponent("signature", "sig1"), chainComponent("signature-input", "sig1")),
			m.legacyFormOnTwoSignatures(),
		},
		// The refused chains whose check sits past the member rule, in both member forms.
		memberFormNegatives(t, m.body, m.agent, m.broker, originMembers),
		memberFormNegatives(t, m.body, m.agent, m.broker, keyDirectoryMembers),
		m.absentHeaderRefusals(),
		m.headerSpellingChains(),
		m.limitChains(),
	)
	for i := range out {
		recordOracleOutcome(t, &out[i])
	}
	return out
}

// acceptedChains are the chains the verifier accepts.
func (m msFixture) acceptedChains() []multisigChainVector {
	m.t.Helper()
	out := make([]multisigChainVector, 0, 5)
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
	return out
}

// budgetAndCoverageRefusals are over-budget chains and covered signatures moved or removed.
func (m msFixture) budgetAndCoverageRefusals() []multisigChainVector {
	m.t.Helper()
	out := make([]multisigChainVector, 0, 4)
	// Three valid signatures under a budget of two: refused before any crypto,
	// whether or not they cover each other.
	out = append(out, m.signed("hop_budget_three_independent_over_two", 2, m.agent, m.broker, m.relay))
	out = append(out, m.signed("hop_budget_three_covering_over_two", 2, m.agent, covering(m.broker), covering(m.relay)))

	// A covering pair with its order swapped: sig2 now covers a signature that
	// appears after it.
	reordered := m.signed("broken_coverage_reordered", 0, m.agent, covering(m.broker))
	reordered.SignatureInput = msSwapTwoMembers(reordered.SignatureInput)
	reordered.Signature = msSwapTwoMembers(reordered.Signature)
	out = append(out, reordered)

	// The covered signature stripped: sig2 covers a label that is not on the request.
	stripped := m.signed("broken_coverage_stripped", 0, m.agent, covering(m.broker))
	stripped.SignatureInput = msDropMember(stripped.SignatureInput, "sig1")
	stripped.Signature = msDropMember(stripped.Signature, "sig1")
	out = append(out, stripped)
	return out
}

// partialCoverage is a second signature covering only the components of sig1 given,
// beside its own.
func (m msFixture) partialCoverage(name string, ofFirst ...CoveredComponent) multisigChainVector {
	m.t.Helper()
	req := msRequest(m.t, []string{msAuth})
	recs := signHopsOn(m.t, req, m.body, []hopSpec{m.agent})
	recs = append(recs, signHopByHand(m.t, req, handHop{
		signer: m.broker, label: "sig2", covered: append(coveredFor(req, "sig2"), ofFirst...),
		memberHeader: signatureAgentMember("sig2", m.broker.directory),
	}))
	return mkMultisigVector(name, req, recs, m.body, 0)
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
	return mkMultisigVector("legacy_form_on_two_signatures", req, recs, m.body, 0)
}

// absentHeaderRefusals are requests signed over an empty Authorization that miss a header.
func (m msFixture) absentHeaderRefusals() []multisigChainVector {
	m.t.Helper()
	// Signed over an EMPTY Authorization, then missing a covered header: refused. Bound
	// EMPTY so that only a port telling absent from empty refuses.
	emptySigned := func(name string, maxSig int, hops ...hopSpec) multisigChainVector {
		req := msRequest(m.t, []string{""})
		recs := signHopsOn(m.t, req, m.body, hops)
		return mkMultisigVector(name, req, recs, m.body, maxSig)
	}
	// A dependency row, which ADR-002 rule 9 allows: the signatures are counted before
	// any is verified, because the budget exists to bound that work, so a request over
	// it is hop_budget even though the header every signature covers is missing.
	absentOver := emptySigned("absent_authorization_over_budget", 2, m.agent, covering(m.broker), covering(m.relay))
	absentOver.OmitHeaders = []string{"Authorization"}
	// A covering pair, in order, whose Signature-Agent header is missing: the one
	// fault is the absent header both signatures cover, so neither names a key
	// directory. Signed in the origin form, which the Python and TypeScript signers
	// still write, so their re-signed headers match the row.
	absentAgent := m.signed("absent_signature_agent_two", 0, m.agent.inOriginForm(), covering(m.broker).inOriginForm())
	absentAgent.OmitHeaders = []string{SignatureAgentHeader}
	return []multisigChainVector{absentOver, absentAgent}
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
// signed by hand, because the shipped signer refuses a window over its own limit.
func (m msFixture) limitChains() []multisigChainVector {
	m.t.Helper()
	day := int64(MaxAcceptedSignatureLifetime / time.Second)
	out := make([]multisigChainVector, 0, 4)
	out = append(out,
		m.longChain("lifetime_at_ceiling", day),
		m.longChain("lifetime_over_ceiling", day+1),
	)
	hops := make([]hopSpec, DefaultMaxSignatures+1)
	for i := range hops {
		hops[i] = hopSpec{seedByte: byte(0xA0 + i), directory: fmt.Sprintf("https://hop%d.example", i)}.inOriginForm()
	}
	out = append(out,
		m.signed("default_budget_eight", 0, hops[:DefaultMaxSignatures]...),
		m.signed("default_budget_nine", 0, hops...),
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
			signer: signer, label: label, covered: coveredFor(req, label),
			memberHeader: signatureAgentMember(label, signer.directory), lifetime: lifetime,
		}))
	}
	v := mkMultisigVector(name, req, recs, m.body, 0)
	v.Expires = msCreated + lifetime
	return v
}
