package helpers_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// signedURLSentinels maps each URLFailure to the sentinel its refusal wraps: what
// errors.Is matched before the token existed. Every token here must have a refused
// row in signedurl-vectors.json, which all three SDKs replay.
var signedURLSentinels = map[helpers.URLFailure]error{
	helpers.URLMissingSignature:     helpers.ErrURLMissingSignature,
	helpers.URLMissingExpiry:        helpers.ErrURLMissingExpiry,
	helpers.URLBadExpiryEncoding:    helpers.ErrURLMissingExpiry,
	helpers.URLBadSignatureEncoding: helpers.ErrURLSignatureInvalid,
	helpers.URLSignatureMismatch:    helpers.ErrURLSignatureInvalid,
	helpers.URLExpired:              helpers.ErrURLExpired,
}

// signedURLRow is the part of a signedurl-vectors.json row the verify face reads.
type signedURLRow struct {
	Name      string `json:"name"`
	PubB64URL string `json:"pub_b64url"`
	SignedURL string `json:"signed_url"`
	NowUnix   int64  `json:"now_unix"`
	Outcome   string `json:"outcome"`
}

// refusedSignedURLRows returns the corpus rows VerifyURLEd25519 refuses.
func refusedSignedURLRows(t *testing.T) []signedURLRow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "signedurl-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []signedURLRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	var refused []signedURLRow
	for _, r := range rows {
		if _, ok := vectorio.Refusal(r.Outcome); ok {
			refused = append(refused, r)
		}
	}
	return refused
}

// TestRefusalError_SignedURLRowsKeepTheirSentinel verifies each refused signedurl
// row and requires what only Go has: a *RefusalError whose Reason is the row's token,
// the sentinel errors.Is matched before the token existed, and that error's message.
// It also requires a refused row for every URLFailure, so a token no row records fails.
func TestRefusalError_SignedURLRowsKeepTheirSentinel(t *testing.T) {
	seen := map[helpers.URLFailure]bool{}
	for _, row := range refusedSignedURLRows(t) {
		reason, _ := vectorio.Refusal(row.Outcome)
		token := helpers.URLFailure(reason)
		seen[token] = true
		t.Run(vectorio.Pointer("signedurl", row.Name), func(t *testing.T) { assertSignedURLRefusal(t, row, token) })
	}
	for token := range signedURLSentinels {
		if !seen[token] {
			t.Errorf("no refused signedurl row records %q", token)
		}
	}
}

// assertSignedURLRefusal verifies row and requires a *RefusalError for token that
// still matches the token's sentinel and keeps the wrapped error's message.
func assertSignedURLRefusal(t *testing.T, row signedURLRow, token helpers.URLFailure) {
	t.Helper()
	sentinel, ok := signedURLSentinels[token]
	if !ok {
		t.Fatalf("row records %q, which is no URLFailure", token)
	}
	pub, err := base64.RawURLEncoding.DecodeString(row.PubB64URL)
	if err != nil {
		t.Fatal(err)
	}
	_, err = helpers.VerifyURLEd25519(row.SignedURL, ed25519.PublicKey(pub), time.Unix(row.NowUnix, 0))
	var refusal *helpers.RefusalError
	if !errors.As(err, &refusal) || refusal.Reason != string(token) {
		t.Fatalf("err = %#v, want a *RefusalError with Reason %q", err, token)
	}
	if !errors.Is(err, sentinel) {
		t.Errorf("errors.Is(err, %v) = false, want true", sentinel)
	}
	if err.Error() != refusal.Err.Error() {
		t.Errorf("message = %q, want the refused-with error's %q", err.Error(), refusal.Err.Error())
	}
}

// TestRefusalError_WithoutAnErrorNamesItsToken requires a RefusalError built with no
// Err to report its token as its message instead of failing.
func TestRefusalError_WithoutAnErrorNamesItsToken(t *testing.T) {
	err := &helpers.RefusalError{Reason: "expired"}
	if got, want := err.Error(), "helpers: refused: expired"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if got := helpers.ReasonOf(err); got != "expired" {
		t.Errorf("ReasonOf = %q, want expired", got)
	}
}

// TestReasonOf_IsEmptyForNoRefusal requires ReasonOf to report no token for a nil
// error, for an error that is not a refusal, and for a wrapped one either.
func TestReasonOf_IsEmptyForNoRefusal(t *testing.T) {
	plain := errors.New("not a refusal")
	for _, err := range []error{nil, plain, errors.Join(plain, errors.New("still not"))} {
		if got := helpers.ReasonOf(err); got != "" {
			t.Errorf("ReasonOf(%v) = %q, want empty", err, got)
		}
	}
}
