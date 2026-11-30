package helpers_test

// Replays testdata/wba-signature-agent-vectors.json through the public verify
// faces, the way the Python and TypeScript ports will: every row's request is
// rebuilt from its columns alone, verified, and held to every column the corpus
// records: the key directory URL, origin and identity of an accepted row; the
// typed refusal, reject reason and Accept-Signature of a refused one; and, for a
// row that supersedes a WG-00 row, the byte identity of the two requests.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/connectserver"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

type wbaCorpusRow struct {
	Name                    string            `json:"name"`
	Method                  string            `json:"method"`
	URL                     string            `json:"url"`
	BodyHex                 string            `json:"body_hex"`
	Authorization           string            `json:"authorization"`
	SignatureAgent          string            `json:"signature_agent"`
	ContentDigest           string            `json:"content_digest"`
	SignatureInput          string            `json:"signature_input"`
	Signature               string            `json:"signature"`
	KeyID                   string            `json:"keyid"`
	ResolverKeyID           string            `json:"resolver_keyid"`
	ResolverPubkeyB64URL    string            `json:"resolver_pubkey_b64url"`
	Now                     int64             `json:"now"`
	ExpectedAcceptSignature string            `json:"expected_accept_signature"`
	ExpectedSignatureAgent  string            `json:"expected_signature_agent"`
	ExpectedKeyDirectory    string            `json:"expected_key_directory"`
	ExpectedIdentity        string            `json:"expected_identity"`
	Outcome                 string            `json:"outcome"`
	Supersedes              string            `json:"supersedes"`
	ExtraHeaders            map[string]string `json:"extra_headers"`
}

type wbaCorpus struct {
	Draft   string         `json:"draft"`
	Vectors []wbaCorpusRow `json:"vectors"`
}

// wbaRefusalErrors binds each cross-language refusal token to the Go sentinel a
// caller matches it with: Go names a refusal by its error value, not a string.
var wbaRefusalErrors = map[string]error{
	"signature_agent_ignored":           helpers.ErrSignatureAgentIgnored,
	"signature_agent_not_key_directory": helpers.ErrSignatureAgentNotKeyDirectory,
	"signature_agent_not_origin":        helpers.ErrSignatureAgentNotOrigin,
	"signature_agent_form":              helpers.ErrSignatureAgentForm,
	"missing_component":                 helpers.ErrMissingRequiredComponent,
	"signature_agent_required":          helpers.ErrSignatureAgentRequired,
}

// wbaFormToken is the token for ErrSignatureAgentForm, which the more specific
// ErrSignatureAgentIgnored wraps.
const wbaFormToken = "signature_agent_form"

func loadWBACorpus(t *testing.T) wbaCorpus {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "wba-signature-agent-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c wbaCorpus
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Vectors) == 0 {
		t.Fatal("the corpus has no vectors")
	}
	return c
}

// wbaCorpusRequest rebuilds a row's request: the base headers from the columns,
// then each extra field line added beside them.
func wbaCorpusRequest(t *testing.T, r wbaCorpusRow) (*http.Request, []byte) {
	t.Helper()
	body, err := hex.DecodeString(r.BodyHex)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(context.Background(), r.Method, r.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"Content-Digest": r.ContentDigest, "Authorization": r.Authorization,
		helpers.SignatureAgentHeader: r.SignatureAgent, "Signature-Input": r.SignatureInput, "Signature": r.Signature,
	} {
		req.Header.Set(name, value)
	}
	names := make([]string, 0, len(r.ExtraHeaders))
	for name := range r.ExtraHeaders {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		req.Header.Add(name, r.ExtraHeaders[name])
	}
	return req, body
}

func TestWBASignatureAgentCorpus_Replay(t *testing.T) {
	c := loadWBACorpus(t)
	if c.Draft != "draft-ietf-webbotauth-httpsig-protocol-01" {
		t.Fatalf("draft = %q", c.Draft)
	}
	accept := loadAcceptCorpus(t)
	for _, r := range c.Vectors {
		t.Run(r.Name, func(t *testing.T) { replayWBARow(t, r, accept) })
	}
}

// replayWBARow holds one row to every column the corpus records for it.
func replayWBARow(t *testing.T, r wbaCorpusRow, accept map[string]wbaCorpusRow) {
	t.Helper()
	assertSupersedes(t, r, accept)
	if !strings.Contains(r.SignatureInput, `;keyid="`+r.KeyID+`"`) {
		t.Errorf("signature_input %q does not declare keyid %q", r.SignatureInput, r.KeyID)
	}
	vr, resolvedIn, err := verifyWBARow(t, r)
	if r.Outcome == "accepted" {
		assertWBAAccepted(t, r, vr, err, resolvedIn)
		return
	}
	token, ok := strings.CutPrefix(r.Outcome, "refused:")
	if !ok {
		t.Fatalf("outcome %q is neither accepted nor refused:<token>", r.Outcome)
	}
	// Every refusal in this corpus is a single-signature one, which a server
	// reports under the reject reason "signature".
	if got := rejectReason(err); got != "signature" {
		t.Errorf("reject reason = %q, want signature", got)
	}
	assertWBARefusal(t, r, token, err)
	if resolvedIn != "" {
		t.Errorf("a refused signature still resolved a key in %q", resolvedIn)
	}
}

// verifyWBARow verifies a row's request through VerifyRequestResolved with a
// resolver that records the directory origin it was handed.
func verifyWBARow(t *testing.T, r wbaCorpusRow) (vr *helpers.VerifiedRequest, resolvedIn string, err error) {
	t.Helper()
	pub, err := base64.RawURLEncoding.DecodeString(r.ResolverPubkeyB64URL)
	if err != nil {
		t.Fatal(err)
	}
	spy := &signatureAgentSpyResolver{
		delegate:  helpers.NewStaticKeyResolver(map[string]ed25519.PublicKey{r.ResolverKeyID: pub}),
		onResolve: func(ctx context.Context, _ string) { resolvedIn = helpers.SignatureAgentFromContext(ctx) },
	}
	req, body := wbaCorpusRequest(t, r)
	vr, err = helpers.VerifyRequestResolved(context.Background(), req, body, spy,
		helpers.VerifyOptions{Now: time.Unix(r.Now, 0)})
	return vr, resolvedIn, err
}

// assertWBAAccepted holds an accepted row to its key directory URL, origin and
// identity, and to the origin the resolver was handed.
func assertWBAAccepted(t *testing.T, r wbaCorpusRow, vr *helpers.VerifiedRequest, err error, resolvedIn string) {
	t.Helper()
	if err != nil {
		t.Fatalf("VerifyRequestResolved: %v", err)
	}
	identity, err := helpers.HostOf(vr.KeyDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if vr.KeyDirectory != r.ExpectedKeyDirectory || vr.SignatureAgent != r.ExpectedSignatureAgent ||
		identity != r.ExpectedIdentity {
		t.Errorf("verified (%q, %q, %q), want (%q, %q, %q)", vr.KeyDirectory, vr.SignatureAgent, identity,
			r.ExpectedKeyDirectory, r.ExpectedSignatureAgent, r.ExpectedIdentity)
	}
	if resolvedIn != r.ExpectedSignatureAgent {
		t.Errorf("the resolver was handed %q, want the directory origin %q", resolvedIn, r.ExpectedSignatureAgent)
	}
}

// assertWBARefusal holds a refusal to the recorded token and Accept-Signature. A
// "form" row must not match any of the more specific Signature-Agent sentinels.
func assertWBARefusal(t *testing.T, r wbaCorpusRow, token string, err error) {
	t.Helper()
	want := wbaRefusalErrors[token]
	if want == nil {
		t.Fatalf("unknown refusal token %q", token)
	}
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
	for name, other := range wbaRefusalErrors {
		if name != token && name != wbaFormToken && errors.Is(err, other) {
			t.Errorf("err = %v also matches %s", err, name)
		}
	}
	if accept, _ := helpers.AcceptSignatureFor(err); accept != r.ExpectedAcceptSignature {
		t.Errorf("Accept-Signature = %q, want %q", accept, r.ExpectedAcceptSignature)
	}
}

// rejectReason is the reject reason token a server answers err with, "" when the
// request verified: connectserver's public classification.
func rejectReason(err error) string {
	if err == nil {
		return ""
	}
	return connectserver.ClassifyReject(err).String()
}

// loadAcceptCorpus indexes verify-request-accept-vectors.json by row name.
func loadAcceptCorpus(t *testing.T) map[string]wbaCorpusRow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "verify-request-accept-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []wbaCorpusRow `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := make(map[string]wbaCorpusRow, len(doc.Vectors))
	for _, v := range doc.Vectors {
		out[v.Name] = v
	}
	return out
}

// assertSupersedes holds a row that supersedes a WG-00 row to the pointer's form,
// "verify-request-accept#<row>", and to carrying that row's exact request.
func assertSupersedes(t *testing.T, r wbaCorpusRow, accept map[string]wbaCorpusRow) {
	t.Helper()
	if r.Supersedes == "" {
		return
	}
	name, ok := strings.CutPrefix(r.Supersedes, "verify-request-accept#")
	old, found := accept[name]
	if !ok || !found {
		t.Fatalf("supersedes %q names no row of verify-request-accept-vectors", r.Supersedes)
	}
	if old.SignatureAgent != r.SignatureAgent || old.SignatureInput != r.SignatureInput ||
		old.Signature != r.Signature {
		t.Errorf("supersedes %s, which carries another request", r.Supersedes)
	}
}
