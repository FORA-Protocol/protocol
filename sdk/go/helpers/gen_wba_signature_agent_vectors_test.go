package helpers

// Signature-Agent golden-vector emitter for WG-01
// (draft-ietf-webbotauth-httpsig-protocol-01).
//
// Under WG-01 a Signature-Agent member is the URL of the signer's key set, and a
// member that carries parameters is ignored. FORA accepts exactly one URL, the
// origin's well-known key directory, and completes a bare https origin to it. This
// corpus pins, for each wire value, the key directory URL and the identity the Go
// verifier reads from it, or the typed refusal it answers with, so the Python and
// TypeScript readers can be ported against it.
//
// Every row is a real signature over the fixed request the single-signature verify
// corpora use (seed 0x77), made by the SDK signer or, for the forms the signer
// refuses, by hand. The member is signed as it appears on the wire, so a refusal
// comes from the member rule and never from the Ed25519 check. Each case states
// the refusal its author intends, and the emitter refuses to write a file where the
// REAL Go verifier disagrees with it: the corpus is derived, never hand-typed.
//
// The signer section pins what a signer configured with a value sends: every
// signing path completes an origin to its well-known URL. core's corpus test
// replays every row through the real transport, and connect's drives the refused
// rows through the client.
//
// This table is the list of Signature-Agent reader and signer cases the three SDKs
// replay. Each outcome is the reason token the refusal carries (RefusalReason),
// which the Signature-Agent errors hold. The Go replays drive the signer rows
// through every signing face, and the refused verifier rows a fresh signature can
// carry through the server face, whose error carries the token this table records,
// and through the delivery-proof verifier, which refuses each as bad_signature_agent
// with that token in the refusal's cause.
//
// Like TestGenerateVectors this test only compares: a mismatch leaves a .got file beside
// the stale corpus (vectorio.Require).

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/wbadir"
)

// wbaSignatureAgentVectorsFile is the committed -01 Signature-Agent corpus.
const wbaSignatureAgentVectorsFile = vectorio.WBASignatureAgentFile

// wbaSignatureAgentVector is one verifier case. It has the single-signature verify
// corpora's shape, so a port replays it with the machinery it already has, plus
// what WG-01 adds: the key directory URL, the identity and the outcome.
type wbaSignatureAgentVector struct {
	verifyRequestRow
	// ExpectedAcceptSignature is the Accept-Signature value a refusal carries.
	ExpectedAcceptSignature string `json:"expected_accept_signature,omitempty"`
	// ExpectedSignatureAgent is the key-directory origin an accepted signature names.
	ExpectedSignatureAgent string `json:"expected_signature_agent,omitempty"`
	// ExpectedKeyDirectory is the key directory URL an accepted signature names
	// (VerifiedRequest.KeyDirectory), with a bare origin completed to it.
	ExpectedKeyDirectory string `json:"expected_key_directory,omitempty"`
	// ExpectedIdentity is the host of that URL, port included when there is one:
	// the identity the signature proves, which Requester.domain must name.
	ExpectedIdentity string `json:"expected_identity,omitempty"`
	// Outcome is "accepted", or "refused:<token>" with the typed refusal.
	Outcome string `json:"outcome"`
}

type wbaSignatureAgentDoc struct {
	Draft   string                    `json:"draft"`
	Vectors []wbaSignatureAgentVector `json:"vectors"`
	Signer  []vectorio.WBASignerRow   `json:"signer"`
}

// wbaWellKnown is the key directory URL served from negAgent.
var wbaWellKnown = wbadir.URL(negAgent)

// wbaCase is one verifier case as its author writes it: the Signature-Agent field
// lines, how the signature covers the member, and the intended refusal.
type wbaCase struct {
	name  string
	lines []string
	// sdk signs with the SDK signer, configured with lines[0]'s member value;
	// otherwise the case is signed by hand with the production parameters.
	sdk     string
	edit    func(*sigParams)
	refusal string
}

// legacyCovered covers Signature-Agent as plain "signature-agent", the legacy
// String form.
func legacyCovered(p *sigParams) {
	p.Covered = append(plainComponents(requiredCoveredComponents...), CoveredComponent{Name: signatureAgentLower})
}

func noEdit(*sigParams) {}

// signWBACase signs the fixed verify request for c and returns its wire columns.
// Field lines after the first are added beside it, as a proxy that splits the
// field would send them.
func signWBACase(t *testing.T, seed []byte, c wbaCase) verifyRequestRow {
	t.Helper()
	sign := signWBACaseByHand
	if c.sdk != "" {
		sign = signWBACaseWithSDK
	}
	r := sign(t, seed, c)
	if got := r.signatureAgent; got != c.lines[0] {
		t.Fatalf("%s: the signed request carries Signature-Agent %q, the case %q", c.name, got, c.lines[0])
	}
	v := negRow(c.name, r, seedPublicB64(seed), negFreshNow)
	switch len(c.lines) {
	case 1:
	case 2:
		// The replay writes signature_agent under the lowercase name, so the second
		// line is spelled in another case to land beside it (assertExtraHeaderSpelling).
		v.ExtraHeaders = map[string]string{"Signature-Agent": c.lines[1]}
	default:
		t.Fatalf("%s: a case carries at most two field lines", c.name)
	}
	return v
}

// signWBACaseWithSDK signs the fixed verify request through the SDK signer,
// configured with c.sdk.
func signWBACaseWithSDK(t *testing.T, seed []byte, c wbaCase) negRequest {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), negMethod, negURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "")
	signer, err := NewEd25519SignerFromSeed(negKeyID, seed)
	if err != nil {
		t.Fatal(err)
	}
	opts := SignOptions{Created: negCreated, Expires: negExpires, SignatureAgent: c.sdk}
	if err := SignRequest(context.Background(), req, negBody, signer, opts); err != nil {
		t.Fatalf("%s: sign: %v", c.name, err)
	}
	return negFrom(req, "")
}

// signWBACaseByHand signs the fixed verify request with the production parameters
// over c's field lines as written, c.edit applied: the forms the shipped signer does
// not make, the bare origin it now completes among them.
func signWBACaseByHand(t *testing.T, seed []byte, c wbaCase) negRequest {
	t.Helper()
	req, signer, p := negHandBase(t, seed, c.lines[0])
	for _, line := range c.lines[1:] {
		req.Header.Add(SignatureAgentHeader, line)
	}
	c.edit(&p)
	if err := signWithParams(context.Background(), req, p, signer, sigWriteSet); err != nil {
		t.Fatalf("%s: sign by hand: %v", c.name, err)
	}
	return negFrom(req, "")
}

// wbaOracle runs v through the REAL Go verifier and returns every expectation the
// corpus records for it.
func wbaOracle(t *testing.T, v verifyRequestRow) (out wbaSignatureAgentVector) {
	t.Helper()
	out.verifyRequestRow = v
	sigs, err := verifyNegRequest(t, v, resolverPubOf(t, v))
	out.Outcome = corpusOutcome(t, "wba-signature-agent.vectors#"+v.Name, err)
	if err != nil {
		out.ExpectedAcceptSignature, _ = AcceptSignatureFor(err)
		return out
	}
	identity, err := HostOf(sigs[0].KeyDirectory)
	if err != nil {
		t.Fatalf("%s: the key directory %q names no host: %v", v.Name, sigs[0].KeyDirectory, err)
	}
	out.ExpectedSignatureAgent = sigs[0].SignatureAgent
	out.ExpectedKeyDirectory = sigs[0].KeyDirectory
	out.ExpectedIdentity = identity
	return out
}

// buildWBASignatureAgentVectors signs every case, takes its expectations from the
// REAL Go verifier, and refuses a case whose outcome is not the one its author
// intended.
func buildWBASignatureAgentVectors(t *testing.T) []wbaSignatureAgentVector {
	t.Helper()
	seed := fixedSeed(0x77)
	cases := wbaCases()
	out := make([]wbaSignatureAgentVector, 0, len(cases))
	for _, c := range cases {
		v := signWBACase(t, seed, c)
		assertExtraHeaderSpelling(t, v.Name, v.ExtraHeaders)
		w := wbaOracle(t, v)
		if w.Outcome != vectorio.Outcome(c.refusal) {
			t.Fatalf("%s: the verifier answers %q, the case intends %q", c.name, w.Outcome, vectorio.Outcome(c.refusal))
		}
		if c.refusal != "" && w.ExpectedAcceptSignature == "" {
			t.Fatalf("%s: a Signature-Agent refusal must carry Accept-Signature", c.name)
		}
		out = append(out, w)
	}
	return out
}

// buildWBASignerVectors records what a signer configured with each value sends,
// through the REAL SignRequest: an origin completed to its well-known URL.
func buildWBASignerVectors(t *testing.T) []vectorio.WBASignerRow {
	t.Helper()
	signer, err := NewEd25519SignerFromSeed(negKeyID, fixedSeed(0x77))
	if err != nil {
		t.Fatal(err)
	}
	_, signerPub := harness.KeyFromSeedBytes(fixedSeed(0x77)).Pair()
	cases := []struct{ name, configured, refusal string }{
		{"origin_completed", negAgent, ""},
		{"well_known_url_as_given", wbaWellKnown, ""},
		{"origin_with_port_completed", "https://relay.example:8443", ""},
		{"no_value", "", wbadir.ReasonRequired},
		{"http_origin", "http://agent.example", wbadir.ReasonNotOrigin},
		{"bare_host", "agent.example", wbadir.ReasonNotOrigin},
		{"origin_with_trailing_dot", negAgent + ".", wbadir.ReasonNotOrigin},
		{"http_well_known_url", wbadir.URL("http://agent.example"), wbadir.ReasonNotOrigin},
		{"other_path", negAgent + "/jwks.json", wbadir.ReasonNotKeyDirectory},
		{"query", wbaWellKnown + "?v=1", wbadir.ReasonNotKeyDirectory},
		{"fragment", negAgent + "#k", wbadir.ReasonNotKeyDirectory},
	}
	out := make([]vectorio.WBASignerRow, 0, len(cases))
	for _, c := range cases {
		req, err := http.NewRequestWithContext(context.Background(), negMethod, negURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		opts := SignOptions{Created: negCreated, Expires: negExpires, SignatureAgent: c.configured}
		err = SignRequest(context.Background(), req, negBody, signer, opts)
		v := vectorio.WBASignerRow{
			Name: c.name, Configured: c.configured, Outcome: corpusOutcome(t, "wba-signature-agent.signer#"+c.name, err),
		}
		if v.Outcome != vectorio.Outcome(c.refusal) {
			t.Fatalf("signer %s: %q, the case intends %q", c.name, v.Outcome, vectorio.Outcome(c.refusal))
		}
		if err == nil {
			v.SignatureAgent = req.Header.Get(SignatureAgentHeader)
			vr, verr := VerifyRequest(
				req,
				negBody,
				signerPub,
				VerifyOptions{Now: time.Unix(negFreshNow, 0)},
			)
			if verr != nil {
				t.Fatalf("signer %s: the verifier refuses what the signer sent: %v", c.name, verr)
			}
			v.ExpectedKeyDirectory = vr.KeyDirectory
		}
		out = append(out, v)
	}
	return out
}
