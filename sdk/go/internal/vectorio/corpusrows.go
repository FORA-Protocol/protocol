package vectorio

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"slices"
	"testing"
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
	// ExpectedMemberRefusal is, for a proof refused as bad_signature_agent, the token of
	// the member rule that refused its Signature-Agent member: the RefusalReason of the
	// PoPError's Err, which a verifier keeps for its log and never answers with; "" for
	// any other row.
	ExpectedMemberRefusal string `json:"expected_member_refusal,omitempty"`
}

// WBASignatureAgentFile is the Web Bot Auth -01 Signature-Agent corpus under
// sdk/go/helpers/testdata. The tests of more than one package read its lists: the
// helpers emitter renders all three, the connect and core replays read the signer
// list through WBASigners, the connectserver replay and the helpers delivery-proof
// test read the refused verifier rows through WBARefusals, and the helpers replay of
// CheckHTTPSOrigin reads the origin list through WBAOrigins.
const WBASignatureAgentFile = "wba-signature-agent-vectors.json"

// VerifyWire is the request a verify vector carries on the wire: the scalar header
// columns, the covered names it does NOT carry, and the extra field lines added
// beside the base ones. The helpers emitters write it, and the helpers replays rebuild
// the request from it (Request). The connectserver replay and the delivery-proof test
// sign afresh over a row's member instead (stack.MemberOf).
type VerifyWire struct {
	Method         string `json:"method"`
	URL            string `json:"url"`
	BodyHex        string `json:"body_hex"`
	Authorization  string `json:"authorization"`
	SignatureAgent string `json:"signature_agent"`
	ContentDigest  string `json:"content_digest"`
	SignatureInput string `json:"signature_input"`
	Signature      string `json:"signature"`
	// OmitHeaders names the header fields the request does NOT carry, deleted after
	// the base ones are set. ABSENT is not EMPTY: the base is rebuilt from the
	// request that ARRIVED, so a covered name with no field line under it cannot be
	// reconstructed at all, while an empty one reconstructs to the empty value the
	// signer bound. It also pins the one dependency of a multi-signature request
	// that ADR-002 rule 9 allows a row to carry: the signatures are counted before
	// any is verified, because the budget bounds that work, so a request over the
	// budget is refused for it even when a header its signatures cover is missing.
	OmitHeaders []string `json:"omit_headers,omitempty"`
	// ExtraHeaders are field lines ADDED after the base ones, never replacing them.
	// A second line under a covered name joins with ", " before the base is rebuilt,
	// which is how an unsigned token slipped in beside a signed one is refused. A
	// replay's header map is keyed by string, so the spelling here MUST differ in
	// case from the lowercased base key or the two lines collapse into one.
	ExtraHeaders map[string]string `json:"extra_headers,omitempty"`
}

// Request rebuilds the request w describes, and returns its body too. tb fails, naming
// the vector called name, when w's body or URL makes no request (NewRequest).
func (w VerifyWire) Request(tb testing.TB, name string) (*http.Request, []byte) {
	tb.Helper()
	req, body := NewRequest(tb, name, w.Method, w.URL, w.BodyHex)
	req.Header.Set("Content-Digest", w.ContentDigest)
	req.Header.Set("Authorization", w.Authorization)
	req.Header.Set("Signature-Agent", w.SignatureAgent)
	req.Header.Set("Signature-Input", w.SignatureInput)
	req.Header.Set("Signature", w.Signature)
	for _, h := range w.OmitHeaders {
		req.Header.Del(h)
	}
	// Add, not Set: an extra line lands BESIDE the base one under the same covered
	// name. Sorted so a rebuilt request is deterministic; map iteration is not.
	for _, h := range slices.Sorted(maps.Keys(w.ExtraHeaders)) {
		req.Header.Add(h, w.ExtraHeaders[h])
	}
	return req, body
}

// NewRequest decodes bodyHex, the body of the vector called name, and builds the
// request of method to url with no header set; it returns the body too. tb fails,
// naming the vector, when either step does.
func NewRequest(tb testing.TB, name, method, url, bodyHex string) (*http.Request, []byte) {
	tb.Helper()
	body, err := hex.DecodeString(bodyHex)
	if err != nil {
		tb.Fatalf("%s: decode body: %v", name, err)
	}
	req, err := http.NewRequestWithContext(tb.Context(), method, url, nil)
	if err != nil {
		tb.Fatalf("%s: new request: %v", name, err)
	}
	return req, body
}

// VerifyRow is the request part of every single-signature verify vector: its name,
// the wire columns (VerifyWire) and the key and clock the verifier is given.
type VerifyRow struct {
	Name string `json:"name"`
	VerifyWire
	// KeyID is the keyid the request's Signature-Input claims.
	KeyID string `json:"keyid"`
	// ResolverKeyID / ResolverPubkeyB64URL describe the key the injected resolver
	// serves: for most cases resolver_keyid==keyid and the pubkey is the true
	// signer key; for neg_wrong_key the resolver serves a DIFFERENT (wrong) key so
	// the crypto check fails.
	ResolverKeyID        string `json:"resolver_keyid"`
	ResolverPubkeyB64URL string `json:"resolver_pubkey_b64url"`
	// Now is the verifier clock the case is pinned to: inside the window, except for
	// neg_expired, which is past expires, and the created-ahead cases, which are before
	// created.
	Now int64 `json:"now"`
}

// WBAVerifierRow is one verifier row of WBASignatureAgentFile. It has the
// single-signature verify corpora's shape (VerifyRow), so a port replays it with the
// machinery it already has, plus what WG-01 adds: the key directory URL, the identity
// and the outcome.
type WBAVerifierRow struct {
	VerifyRow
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

// WBARefusals reads every refused verifier row of WBASignatureAgentFile in dir, the
// helpers testdata directory. No such row is an error: a replay over none would check
// nothing.
func WBARefusals(dir fs.FS) ([]WBAVerifierRow, error) {
	rows, err := wbaList[WBAVerifierRow](dir, "vectors")
	if err != nil {
		return nil, err
	}
	refused := slices.DeleteFunc(rows, func(r WBAVerifierRow) bool { return r.Outcome == Accepted })
	if len(refused) == 0 {
		return nil, errors.New("vectorio: the Signature-Agent corpus has no refused verifier row")
	}
	return refused, nil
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

// WBAOriginRow is one origin case of WBASignatureAgentFile: a value, and whether
// CheckHTTPSOrigin reads it as the ASCII serialization of an https origin.
type WBAOriginRow struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	// Outcome is "accepted", or "refused:signature_agent_not_origin".
	Outcome string `json:"outcome"`
}

// WBAOrigins reads the origin list of WBASignatureAgentFile in dir, the helpers
// testdata directory. A list with no row is an error: a replay over it would check
// nothing.
func WBAOrigins(dir fs.FS) ([]WBAOriginRow, error) { return wbaList[WBAOriginRow](dir, "origin") }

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
