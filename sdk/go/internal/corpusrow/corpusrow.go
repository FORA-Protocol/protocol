// Package corpusrow declares the rows of signedurl-vectors.json and pop-vectors.json,
// which the emitters in package helpers and the replays in package helpers_test both
// read, and names each of the two corpora once: its file and the registry id its row
// pointers carry.
package corpusrow

import "github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"

// The two corpora: each file under sdk/go/helpers/testdata and its registry id in
// sdk/parity/corpora.json.
const (
	SignedURLFile = "signedurl-vectors.json"
	PopFile       = "pop-vectors.json"
	signedURLID   = "signedurl"
	popID         = "pop"
)

// SignedURLPointer names the row of signedurl-vectors.json whose name is name.
func SignedURLPointer(name string) string { return vectorio.Pointer(signedURLID, name) }

// PopPointer names the row of pop-vectors.json whose name is name.
func PopPointer(name string) string { return vectorio.Pointer(popID, name) }

// SignedURL is a row of signedurl-vectors.json. The SIGN-parity fields (SignerSeedHex,
// SourceURL, AgentID, ExpUnix) let a TS/python port re-sign the exact SOURCE under the
// oracle's seed and reproduce the emitted SignedURL string byte-for-byte; a row no
// signer produced leaves them empty.
type SignedURL struct {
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

// Pop is a row of pop-vectors.json.
type Pop struct {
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
