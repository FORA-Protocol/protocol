package helpers

// Delegation chain cases — shared, signed, with declared outcomes.
//
// TestGenerateDelegationChains mints every case from fixed seeds and a fixed clock and
// requires testdata/delegation-chains.json to match; a mismatch leaves a .got file beside
// it (vectorio.Check). Every expected outcome is DECLARED in the case table from the
// profile text, never read back from VerifyDelegation; TestDelegationChainsReplay then
// drives the committed file through the verifier and fails on any disagreement. An
// Exchange's own tests, and the TypeScript and Python verifiers when they land, replay the
// same file. It is deliberately not named *-vectors.json: that suffix is the promise of
// tri-language replay, which the deferred ports cannot keep yet (see the delegation
// verifier DECISION in docs/sdk-parity-matrix.md).
//
// Every refusal declares token_index under the DelegationError.Token contract:
// 0 when the refusal is found while a token is decoded, before the chain depth
// is known (size, syntax, header and claim checks), otherwise the root-relative
// position, 1 for the root and depth for the terminal token.
//
// A case's mirrors are the plaintext Delegation fields an Exchange receives
// next to the token. Nothing in this repository reads them: the verifier takes
// only the token. Only an Exchange's own tests replay the mirrors, by sending
// the case's Delegation message and checking the offers come out as declared.
const delegationChainsPath = "testdata/delegation-chains.json"

// chainFileNote is written at the top of delegation-chains.json so a reader of
// the file sees the two contracts above without opening this generator.
const chainFileNote = "Signed delegation chain cases with declared outcomes; regenerate with scripts/vectors.sh. " +
	"expect.token_index is 0 when the refusal is found while decoding, before the chain depth is known " +
	"(size, syntax, header and claim checks), " +
	"otherwise the root-relative position, 1 for the root. " +
	"mirrors are the plaintext Delegation fields next to the token; " +
	"only an Exchange's own tests replay them, nothing in the protocol repository reads them."

type chainFile struct {
	Note  string      `json:"note"`
	Cases []chainCase `json:"cases"`
}

type chainTrust struct {
	Identity string `json:"identity"`
	KeyX     string `json:"key_x"` // base64url Ed25519 public key, the OKP "x"
}

type chainMirrors struct {
	Issuer          string   `json:"issuer"`
	PrincipalDomain string   `json:"principal_domain"`
	Scopes          []string `json:"scopes"`
	ExpiresAt       string   `json:"expires_at"`
}

type chainExpect struct {
	Valid      bool     `json:"valid"`
	Failure    string   `json:"failure,omitempty"`
	Token      int      `json:"token_index,omitempty"` // DelegationError.Token for a refusal
	RootIssuer string   `json:"root_issuer,omitempty"`
	Holder     string   `json:"holder,omitempty"`
	Scopes     []string `json:"scopes,omitempty"`
	ExpiresAt  string   `json:"expires_at,omitempty"`
	Depth      int      `json:"depth,omitempty"`
}

type chainCase struct {
	Name     string        `json:"name"`
	Note     string        `json:"note"`
	Token    string        `json:"token"`
	Trusted  []chainTrust  `json:"trusted"`
	Audience string        `json:"audience"`
	Holder   string        `json:"holder"`
	Now      string        `json:"now"`
	Mirrors  *chainMirrors `json:"mirrors,omitempty"`
	Expect   chainExpect   `json:"expect"`
}
