package helpers_test

// The refused rows of the signed-URL corpus, with the check of each row's refusal.

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// signedURLSentinels maps each URLFailure to the sentinel its refusal wraps.
var signedURLSentinels = map[helpers.URLFailure]error{
	helpers.URLMissingSignature:     helpers.ErrURLMissingSignature,
	helpers.URLMissingExpiry:        helpers.ErrURLMissingExpiry,
	helpers.URLBadExpiryEncoding:    helpers.ErrURLMissingExpiry,
	helpers.URLBadSignatureEncoding: helpers.ErrURLSignatureInvalid,
	helpers.URLSignatureMismatch:    helpers.ErrURLSignatureInvalid,
	helpers.URLExpired:              helpers.ErrURLExpired,
}

// refusedSignedURLRows returns the corpus rows VerifyURLEd25519 refuses.
func refusedSignedURLRows(t *testing.T) []vectorio.SignedURLRow {
	t.Helper()
	var refused []vectorio.SignedURLRow
	for _, r := range readCorpusRows[vectorio.SignedURLRow](t, vectorio.SignedURLFile) {
		token, err := vectorio.RefusalOf(r.Outcome)
		if err != nil {
			t.Fatalf("%s: %v", vectorio.SignedURLPointer(r.Name), err)
		}
		if token != "" {
			refused = append(refused, r)
		}
	}
	return refused
}

// assertSignedURLRefusal verifies row and requires a *RefusalError for token that
// still matches the token's sentinel and keeps the wrapped error's message.
func assertSignedURLRefusal(t *testing.T, row vectorio.SignedURLRow, token helpers.URLFailure) {
	t.Helper()
	sentinel, ok := signedURLSentinels[token]
	if !ok {
		t.Fatalf("row records %q, which has no sentinel in signedURLSentinels", token)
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
