package helpers

// Directory-response golden-vector emitter (reference-implementation ADR-020 §8). A key directory's
// response is signed once per listed key; the Python and TypeScript faces replay
// this corpus against their own response verifiers, and must reach the verdict
// the REAL Go VerifyDirectoryResponse reaches: the set of listed keys that signed
// the response, or the error class for a response that cannot be checked at all.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

type directoryResponseVector struct {
	Name string `json:"name"`
	// Section is set on a vector copied from the Web Bot Auth draft: the appendix
	// section it comes from.
	Section string `json:"section,omitempty"`
	// Authority is the host[:port] the directory was fetched from, the value of
	// "@authority";req.
	Authority      string `json:"authority"`
	Body           string `json:"body"`
	ContentDigest  string `json:"content_digest,omitempty"`
	SignatureInput string `json:"signature_input,omitempty"`
	Signature      string `json:"signature,omitempty"`
	// Keys are the Ed25519 keys the body lists, base64url without padding.
	Keys []string `json:"keys"`
	// SignerSeedsHex are the seeds of the keys that signed, in label order, so a
	// sign-face port can reproduce the headers.
	SignerSeedsHex []string `json:"signer_seeds_hex,omitempty"`
	Created        int64    `json:"created,omitempty"`
	Expires        int64    `json:"expires,omitempty"`
	Now            int64    `json:"now"`
	// ExpectedBase is set on a vector whose source states the signature base: the
	// base every SDK must rebuild byte for byte from the first signature.
	ExpectedBase string `json:"expected_base,omitempty"`
	// ExpectedVerified are the RFC 7638 thumbprints of the listed keys whose
	// response signature verifies, sorted. ExpectedError is "digest_mismatch" or
	// "unsigned" for a response that cannot be checked at all, "" otherwise.
	ExpectedVerified []string `json:"expected_verified"`
	ExpectedError    string   `json:"expected_error"`
}

// The window and the clock the directory vectors are signed and judged at.
const (
	directoryCreated = int64(1790812200)
	directoryExpires = int64(1790815800)
	directoryNow     = int64(1790812300)
)

// directoryFixture holds the two keys the directory vectors are signed with.
type directoryFixture struct {
	t             *testing.T
	agent, second []byte // seeds
}

// listed is the "keys" member of a vector whose body lists the seeds' keys.
func (f directoryFixture) listed(seeds ...[]byte) []string {
	out := make([]string, 0, len(seeds))
	for _, seed := range seeds {
		out = append(out, seedPublicB64(seed))
	}
	return out
}

// twoKeyBody is a directory listing both keys.
func (f directoryFixture) twoKeyBody() string {
	return `{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","x":"` + seedPublicB64(f.agent) +
		`"},{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","x":"` + seedPublicB64(f.second) + `"}]}`
}

// directorySigning is one directory response the real signer signs.
type directorySigning struct {
	name, authority, body string
	seeds                 [][]byte
	keys                  []string
	created, expires      int64
}

func (f directoryFixture) signed(s directorySigning) directoryResponseVector {
	t := f.t
	t.Helper()
	signers := make([]Signer, 0, len(s.seeds))
	hexSeeds := make([]string, 0, len(s.seeds))
	for _, seed := range s.seeds {
		signer, err := NewEd25519SignerFromSeed(seedThumbprint(t, seed), seed)
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, signer)
		hexSeeds = append(hexSeeds, hexOf(seed))
	}
	d, err := SignDirectoryResponse(
		context.Background(),
		s.authority,
		[]byte(s.body),
		signers,
		DirectoryResponseWindow{Created: s.created, Expires: s.expires},
	)
	if err != nil {
		t.Fatalf("%s: %v", s.name, err)
	}
	return directoryResponseVector{
		Name: s.name, Authority: s.authority, Body: s.body,
		ContentDigest: d.ContentDigest, SignatureInput: d.SignatureInput, Signature: d.Signature,
		Keys: s.keys, SignerSeedsHex: hexSeeds, Created: s.created, Expires: s.expires, Now: directoryNow,
	}
}

func buildDirectoryResponseVectors(t *testing.T) []directoryResponseVector {
	t.Helper()
	f := directoryFixture{t: t, agent: harness.SeedBytes(vectorio.RFC8037SeedHex), second: fixedSeed(0xA1)}
	// The order here is the corpus order. The last vector is the draft's own signed
	// directory response, which carries no alg.
	out := slices.Concat(
		f.signedResponses(),
		f.alteredResponses(),
		f.handSignedResponses(),
		[]directoryResponseVector{appendixEDirectory()},
	)
	for i := range out {
		out[i].ExpectedVerified, out[i].ExpectedError = directoryOracle(t, out[i])
	}
	requireAlgVerdicts(t, out)
	return out
}

// signedResponses are responses the real signer signs and nothing alters.
func (f directoryFixture) signedResponses() []directoryResponseVector {
	f.t.Helper()
	return []directoryResponseVector{
		// The authentication page's Key Directory example, byte for byte.
		f.signed(directorySigning{
			name: "doc_directory_example", authority: vectorio.DocAgentHost, body: vectorio.DocDirectoryBody,
			seeds: [][]byte{f.agent}, keys: f.listed(f.agent), created: directoryCreated, expires: directoryExpires,
		}),
		f.signed(directorySigning{
			name:      "two_keys_both_signed",
			authority: "agent.example:8443",
			body:      f.twoKeyBody(),
			seeds: [][]byte{
				f.agent,
				f.second,
			},
			keys:    f.listed(f.agent, f.second),
			created: directoryCreated,
			expires: directoryExpires,
		}),
		f.signed(directorySigning{
			name: "two_keys_one_signed", authority: "agent.example:8443", body: f.twoKeyBody(),
			seeds: [][]byte{f.agent}, keys: f.listed(f.agent, f.second), created: directoryCreated, expires: directoryExpires,
		}),
		f.signed(directorySigning{
			name:      "expired",
			authority: vectorio.DocAgentHost,
			body:      vectorio.DocDirectoryBody,
			seeds: [][]byte{
				f.agent,
			},
			keys:    f.listed(f.agent),
			created: directoryCreated - 20000,
			expires: directoryCreated - 10000,
		}),
		f.signed(directorySigning{
			name:      "created_in_the_future",
			authority: vectorio.DocAgentHost,
			body:      vectorio.DocDirectoryBody,
			seeds: [][]byte{
				f.agent,
			},
			keys:    f.listed(f.agent),
			created: directoryCreated + 10000,
			expires: directoryExpires + 10000,
		}),
		f.signed(directorySigning{
			name: "key_not_listed", authority: vectorio.DocAgentHost, body: vectorio.DocDirectoryBody,
			seeds: [][]byte{f.second}, keys: f.listed(f.agent), created: directoryCreated, expires: directoryExpires,
		}),
	}
}

// alteredResponses are signed responses presented otherwise than they were signed, and
// one with no signature.
func (f directoryFixture) alteredResponses() []directoryResponseVector {
	f.t.Helper()
	wrongHost := f.signed(directorySigning{
		name: "signed_for_another_authority", authority: "evil.example", body: vectorio.DocDirectoryBody,
		seeds: [][]byte{f.agent}, keys: f.listed(f.agent), created: directoryCreated, expires: directoryExpires,
	})
	wrongHost.Authority = vectorio.DocAgentHost
	changed := f.signed(directorySigning{
		name: "body_changed", authority: vectorio.DocAgentHost, body: vectorio.DocDirectoryBody,
		seeds: [][]byte{f.agent}, keys: f.listed(f.agent), created: directoryCreated, expires: directoryExpires,
	})
	changed.Body = vectorio.DocDirectoryBody + " "
	unsigned := directoryResponseVector{
		Name: "unsigned", Authority: vectorio.DocAgentHost, Body: vectorio.DocDirectoryBody,
		ContentDigest: ContentDigest([]byte(vectorio.DocDirectoryBody)), Keys: f.listed(f.agent), Now: directoryNow,
	}
	return []directoryResponseVector{wrongHost, changed, unsigned}
}

// handSignedResponses are signed by hand: tag and covered set are checked per
// signature. A response signature with no alg verifies: the key, which is Ed25519,
// decides the algorithm. An alg that is present must name ed25519, so an empty one and
// another algorithm verify no key.
func (f directoryFixture) handSignedResponses() []directoryResponseVector {
	f.t.Helper()
	byHand := func(name string, covered []CoveredComponent, tag string, a sigAlg) directoryResponseVector {
		return signedDirectoryByHand(f.t, f.agent, handDirectory{name: name, covered: covered, tag: tag, alg: a})
	}
	byAlg := func(name string, a sigAlg) directoryResponseVector {
		return byHand(name, directoryResponseCovered, DirectoryResponseTag, a)
	}
	return []directoryResponseVector{
		byHand("wrong_tag", directoryResponseCovered, "web-bot-auth", algShipped),
		byHand("no_authority_covered", []CoveredComponent{{Name: "content-digest"}}, DirectoryResponseTag, algShipped),
		byAlg("no_alg", algOmitted),
		byAlg("empty_alg", algEmpty),
		byAlg("unsupported_alg", algOther),
	}
}

// requireAlgVerdicts keeps the alg cases from being absorbed by a regeneration: a
// missing alg verifies the one signing key, and a present alg that is not ed25519
// verifies none.
func requireAlgVerdicts(t *testing.T, out []directoryResponseVector) {
	t.Helper()
	want := map[string]int{"no_alg": 1, appendixEDirectoryName: 1, "empty_alg": 0, "unsupported_alg": 0}
	for _, v := range out {
		keys, judged := want[v.Name]
		if judged && (len(v.ExpectedVerified) != keys || v.ExpectedError != "") {
			t.Fatalf("%s: verified %v (error %q), want %d key(s)", v.Name, v.ExpectedVerified, v.ExpectedError, keys)
		}
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return string(out)
}

// handDirectory is what a hand-signed directory response differs in.
type handDirectory struct {
	name    string
	covered []CoveredComponent
	tag     string
	alg     sigAlg
}

// signedDirectoryByHand signs the documented directory with seed over an arbitrary
// covered set, tag and alg, as a nonconformant server, or one following the draft's
// minimum, would.
func signedDirectoryByHand(t *testing.T, seed []byte, h handDirectory) directoryResponseVector {
	t.Helper()
	const authority, body = vectorio.DocAgentHost, vectorio.DocDirectoryBody
	priv, _ := harness.KeyFromSeedBytes(seed).Pair()
	p := sigParams{
		Label: "sig1", Covered: h.covered, KeyID: seedThumbprint(t, seed),
		Created: directoryCreated, Expires: directoryExpires, Tag: h.tag,
	}
	p.RawInner = innerWithAlg(p, h.alg)
	digest := ContentDigest([]byte(body))
	raw := ed25519.Sign(priv, []byte(directoryResponseBaseFor(authority, digest, p)))
	return directoryResponseVector{
		Name: h.name, Authority: authority, Body: body, ContentDigest: digest,
		SignatureInput: "sig1=" + p.RawInner, Signature: "sig1=:" + base64.StdEncoding.EncodeToString(raw) + ":",
		Keys: []string{seedPublicB64(seed)}, SignerSeedsHex: []string{hexOf(seed)},
		Created: directoryCreated, Expires: directoryExpires, Now: directoryNow,
	}
}

// header is the response headers the vector carries.
func (v directoryResponseVector) header() http.Header {
	h := http.Header{}
	if v.ContentDigest != "" {
		h.Set("Content-Digest", v.ContentDigest)
	}
	if v.SignatureInput != "" {
		h.Set("Signature-Input", v.SignatureInput)
		h.Set("Signature", v.Signature)
	}
	return h
}

// directoryOracle runs the REAL VerifyDirectoryResponse over the vector.
func directoryOracle(t *testing.T, v directoryResponseVector) ([]string, string) {
	t.Helper()
	h := v.header()
	keys := make([]ed25519.PublicKey, 0, len(v.Keys))
	for _, k := range v.Keys {
		raw, err := base64.RawURLEncoding.DecodeString(k)
		if err != nil {
			t.Fatalf("%s: key: %v", v.Name, err)
		}
		keys = append(keys, ed25519.PublicKey(raw))
	}
	verified, err := VerifyDirectoryResponse(v.Authority, h, []byte(v.Body), keys, time.Unix(v.Now, 0))
	switch {
	case errors.Is(err, ErrDigestMismatch):
		return []string{}, "digest_mismatch"
	case errors.Is(err, ErrDirectoryResponseUnsigned):
		return []string{}, "unsigned"
	case err != nil:
		t.Fatalf("%s: unexpected error class: %v", v.Name, err)
	}
	out := make([]string, 0, len(verified))
	for tp := range verified {
		out = append(out, tp)
	}
	slices.Sort(out)
	return out, ""
}

// checkDirectoryBase holds directoryResponseBaseFor, the base the verifier builds,
// to the vector's expected_base when it states one.
func checkDirectoryBase(t *testing.T, v directoryResponseVector) {
	t.Helper()
	if v.ExpectedBase == "" {
		return
	}
	all, _, err := parseAllSignatures(v.header())
	if err != nil {
		t.Fatalf("%s: parse: %v", v.Name, err)
	}
	if base := directoryResponseBaseFor(v.Authority, v.ContentDigest, all[0]); base != v.ExpectedBase {
		t.Fatalf("%s: signature base\n%q\nwant\n%q", v.Name, base, v.ExpectedBase)
	}
}

// TestGenerateDirectoryResponseVectors emits the directory-response corpus: it only
// compares (it asserts the committed file matches a fresh emit), and a mismatch leaves a
// .got file beside the corpus (vectorio.Check).
func TestGenerateDirectoryResponseVectors(t *testing.T) {
	vectors := buildDirectoryResponseVectors(t)
	for _, v := range vectors {
		checkDirectoryBase(t, v)
		got, gotErr := directoryOracle(t, v)
		if gotErr != v.ExpectedError || !slices.Equal(got, v.ExpectedVerified) {
			t.Fatalf("%s: oracle (%v, %q), recorded (%v, %q)", v.Name, got, gotErr, v.ExpectedVerified, v.ExpectedError)
		}
	}
	path := filepath.Join("testdata", "directory-response-vectors.json")
	doc := map[string]any{"vectors": vectors}
	vectorio.Require(t, path, doc)
}
