package vectorio

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
)

// The signed-URL and proof-of-possession corpora: each one's file under
// sdk/go/helpers/testdata and its registry id in sdk/parity/corpora.json.
const (
	SignedURLFile = "signedurl-vectors.json"
	PopFile       = "pop-vectors.json"
	signedURLID   = "signedurl"
	popID         = "pop"
)

// SignedURLPointer names the row of signedurl-vectors.json whose name is name.
func SignedURLPointer(name string) string { return Pointer(signedURLID, name) }

// PopPointer names the row of pop-vectors.json whose name is name.
func PopPointer(name string) string { return Pointer(popID, name) }

// SignedURLRow is a row of signedurl-vectors.json. The SIGN-parity fields (SignerSeedHex,
// SourceURL, AgentID, ExpUnix) let a TS/python port re-sign the exact SOURCE under the
// oracle's seed and reproduce the emitted SignedURL string byte-for-byte; a row no
// signer produced leaves them empty.
type SignedURLRow struct {
	Name      string `json:"name"`
	PubB64URL string `json:"pub_b64url"`
	KID       string `json:"kid"`
	SignedURL string `json:"signed_url"`
	NowUnix   int64  `json:"now_unix"`
	// Outcome is what the REAL Go VerifyURLEd25519 answers at NowUnix, in the corpus
	// outcome format: "accepted", or "refused:" and the RefusalReason token.
	Outcome string `json:"outcome"`
	// --- SIGN-parity additions ---
	SignerSeedHex string `json:"signer_seed_hex"`
	SourceURL     string `json:"source_url"`
	AgentID       string `json:"agent_id"`
	ExpUnix       int64  `json:"exp_unix"`
}

// PopRow is a row of pop-vectors.json.
type PopRow struct {
	Name               string `json:"name"`
	Method             string `json:"method"`
	URL                string `json:"url"`
	AgentID            string `json:"agent_id"`
	PresentedKeyB64URL string `json:"presented_key_b64url"`
	// SignerSeedHex is the raw Ed25519 seed of the key that PRODUCED the
	// vector's signature, so a sign-face port can re-sign and byte-compare
	// against the stored Signature (the same self-contained-oracle shape
	// acceptance-vectors.json uses via seed_hex).
	SignerSeedHex string `json:"signer_seed_hex"`
	// AgentDirectory is the value the proof names as the agent's key directory
	// (the configured value of a signer-made proof, the member value of a
	// hand-signed one), and Nonce the nonce it signed with ("" for none): the
	// inputs a sign-face port needs beyond the seed to reproduce the stored bytes.
	AgentDirectory string `json:"agent_directory"`
	Nonce          string `json:"nonce,omitempty"`
	// SignatureAgent is the Signature-Agent header the fetch carries.
	SignatureAgent string `json:"signature_agent"`
	SignatureInput string `json:"signature_input"`
	Signature      string `json:"signature"`
	NowUnix        int64  `json:"now_unix"`
	// Outcome is what the REAL Go VerifyAgentBinding answers: "accepted", or
	// "refused:" and the PoPFailure token. ExpectedAcceptSignature is the
	// Accept-Signature value the refusal carries ("" for none).
	Outcome                 string `json:"outcome"`
	ExpectedAcceptSignature string `json:"expected_accept_signature,omitempty"`
	// ExpectedKeyDirectory is the key directory URL an accepted proof names
	// (VerifiedAgentBinding.KeyDirectory), a bare origin completed to it; "" for
	// a refused proof.
	ExpectedKeyDirectory string `json:"expected_key_directory,omitempty"`
}

// WBASignatureAgentFile is the Web Bot Auth -01 Signature-Agent corpus under
// sdk/go/helpers/testdata. The tests of more than one package read its two lists:
// the helpers emitter renders both, the connect and core replays read the signer
// list through WBASigners, and the connectserver replay and the helpers
// delivery-proof test read verifier rows through WBAMemberRefusals.
const WBASignatureAgentFile = "wba-signature-agent-vectors.json"

// WBAMemberRow is a verifier row of WBASignatureAgentFile as a replay outside the
// helpers package reads it: the request's Signature-Agent field, the signature's
// Signature-Input, any further field line, and what the Go verifier answers.
type WBAMemberRow struct {
	Name           string `json:"name"`
	SignatureAgent string `json:"signature_agent"`
	SignatureInput string `json:"signature_input"`
	// ExtraHeaders holds the field lines the request carries beside the first one.
	ExtraHeaders map[string]string `json:"extra_headers,omitempty"`
	// Outcome is "accepted", or "refused:<token>" with the typed refusal.
	Outcome string `json:"outcome"`
	// ExpectedAcceptSignature is the Accept-Signature value a refusal carries.
	ExpectedAcceptSignature string `json:"expected_accept_signature,omitempty"`
}

// WBAMemberRefusals reads the verifier rows of WBASignatureAgentFile in dir, the
// helpers testdata directory, that a replay can carry on a signature of its own: the
// refused rows whose signature covers the member keyed sig1, the member every SDK
// signer writes, on one field line. The member rule runs before the signature check,
// so a request signed afresh, with its Signature-Agent then set to a row's, is refused
// as the row records, and a proof so changed is refused for its member, with the row's
// token in the refusal's cause. No such row is an error: a replay over none would
// check nothing.
func WBAMemberRefusals(dir fs.FS) ([]WBAMemberRow, error) {
	rows, err := wbaList[WBAMemberRow](dir, "vectors")
	if err != nil {
		return nil, err
	}
	var out []WBAMemberRow
	for _, r := range rows {
		if r.Outcome != Accepted && len(r.ExtraHeaders) == 0 &&
			strings.Contains(r.SignatureInput, `"signature-agent";key="sig1"`) {
			out = append(out, r)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("vectorio: the Signature-Agent corpus has no refused row keyed sig1 on one field line")
	}
	return out, nil
}

// WBASignerRow is one signer case of WBASignatureAgentFile: the value a signer is
// configured with, and the Signature-Agent it sends or the refusal it signs nothing
// with.
type WBASignerRow struct {
	Name       string `json:"name"`
	Configured string `json:"configured"`
	// SignatureAgent is the Signature-Agent header of the signed request.
	SignatureAgent       string `json:"signature_agent,omitempty"`
	ExpectedKeyDirectory string `json:"expected_key_directory,omitempty"`
	// Outcome is "accepted", or "refused:<token>" when the signer signs nothing.
	Outcome string `json:"outcome"`
}

// WBASigners reads the signer list of WBASignatureAgentFile in dir, the helpers
// testdata directory. A list with no row is an error: a replay over it would check
// nothing.
func WBASigners(dir fs.FS) ([]WBASignerRow, error) { return wbaList[WBASignerRow](dir, "signer") }

// wbaList reads the list named list of WBASignatureAgentFile in dir, and refuses
// an empty one.
func wbaList[R any](dir fs.FS, list string) ([]R, error) {
	raw, err := fs.ReadFile(dir, WBASignatureAgentFile)
	if err != nil {
		return nil, err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var rows []R
	if b, ok := doc[list]; ok {
		if err := json.Unmarshal(b, &rows); err != nil {
			return nil, err
		}
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("vectorio: the Signature-Agent corpus has no %s rows", list)
	}
	return rows, nil
}
