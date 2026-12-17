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
// Every refused row is of one of two kinds, and the emitter refuses to write a corpus
// with a refused row of neither kind or of both, or a mark that names no refused row
// (requireEveryRefusalAccountedFor). A row derived from its accepted control is that
// control with one declared change (msFixture.derive, or the derivation a hand-signed
// row's builder declares, as wrongDirectoryMember does), so it fails for that change
// alone: the emitter refuses to write a corpus where such a row differs from its control
// in any other column or not in a declared one, declares a column no row has, or is not
// refused, or where the control is not accepted (requireDerivedFromControls). A row
// with no accepted control is marked as such (msFixture.withoutControl) and held to no
// control: a chain built with its fault, such as one over the hop budget, and the
// dependency row absent_authorization_over_budget, whose chain without the change is
// refused too (absentHeaderRefusals).
//
// Determinism: every hop key is derived from a FIXED fixedSeed byte and the
// created/expires window is pinned, so a re-emit is byte-identical (drift-gated).

import (
	"context"
	"encoding/hex"
	"net/http"
	"slices"
	"testing"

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

// msFixture is the body and the three signers the multi-signature cases use, the
// accepted chains by name, which the refused rows that change a chain derive from
// (derive), and the names of the refused rows that have no accepted control
// (withoutControl).
type msFixture struct {
	t                    *testing.T
	body                 []byte
	agent, broker, relay hopSpec
	controls             map[string]multisigChainVector
	uncontrolled         map[string]bool
}

// covering returns h covering the signature before it.
func covering(h hopSpec) hopSpec {
	h.cover = true
	return h
}

// signed signs a fresh request with hops and records it under a budget of maxSig.
func (m msFixture) signed(name string, maxSig int, hops ...hopSpec) multisigChainVector {
	m.t.Helper()
	return m.signedOver(name, msAuth, maxSig, hops...)
}

// signedOver is signed with the request's one Authorization field line given.
func (m msFixture) signedOver(name, authorization string, maxSig int, hops ...hopSpec) multisigChainVector {
	m.t.Helper()
	req := msRequest(m.t, []string{authorization})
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

		uncontrolled: map[string]bool{},
	}
	accepted := m.acceptedChains()
	m.controls = make(map[string]multisigChainVector, len(accepted))
	for _, v := range accepted {
		m.controls[v.Name] = v
	}
	originNegatives, originDerived := m.memberFormNegatives(originMembers)
	urlNegatives, urlDerived := m.memberFormNegatives(keyDirectoryMembers)
	budget, budgetDerived := m.budgetAndCoverageRefusals()
	absent, absentDerived := m.absentHeaderRefusals()
	// The order here is the corpus order.
	out := slices.Concat(
		accepted,
		budget,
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
		originNegatives,
		urlNegatives,
		absent,
		m.headerSpellingChains(),
		m.limitChains(),
	)
	for i := range out {
		recordOracleOutcome(t, &out[i])
	}
	derived := slices.Concat(originDerived, urlDerived, budgetDerived, absentDerived)
	requireDerivedFromControls(t, out, derived)
	requireEveryRefusalAccountedFor(t, out, derived, m.uncontrolled)
	return out
}
