package helpers_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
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

// urlFailureTokens returns the value of every constant signedurl.go declares with the
// type URLFailure, read from its source, so a constant added there is checked below without
// being listed by hand.
func urlFailureTokens(t *testing.T) []helpers.URLFailure {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "signedurl.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var tokens []helpers.URLFailure
	ast.Inspect(f, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		if typ, ok := spec.Type.(*ast.Ident); ok && typ.Name == "URLFailure" {
			tokens = append(tokens, urlFailureValues(t, spec)...)
		}
		return false
	})
	if len(tokens) == 0 {
		t.Fatal("signedurl.go declares no URLFailure constant")
	}
	return tokens
}

// urlFailureValues returns the URLFailure values the string literals of spec assign.
func urlFailureValues(t *testing.T, spec *ast.ValueSpec) []helpers.URLFailure {
	t.Helper()
	values := make([]helpers.URLFailure, 0, len(spec.Values))
	for _, v := range spec.Values {
		lit, ok := v.(*ast.BasicLit)
		if !ok {
			t.Fatalf("a URLFailure constant is not a string literal: %T", v)
		}
		value, err := strconv.Unquote(lit.Value)
		if err != nil {
			t.Fatal(err)
		}
		values = append(values, helpers.URLFailure(value))
	}
	return values
}

// TestRefusalError_SignedURLRowsKeepTheirSentinel verifies each refused signedurl
// row and requires what only Go has: a *RefusalError whose Reason is the row's token,
// the sentinel errors.Is matched before the token existed, and that error's message.
// It also requires a refused row for every constant signedurl.go declares with the type
// URLFailure, so such a token that no row records fails.
func TestRefusalError_SignedURLRowsKeepTheirSentinel(t *testing.T) {
	seen := map[helpers.URLFailure]bool{}
	for _, row := range refusedSignedURLRows(t) {
		reason, _ := vectorio.RefusalOf(row.Outcome)
		token := helpers.URLFailure(reason)
		seen[token] = true
		t.Run(vectorio.SignedURLPointer(row.Name), func(t *testing.T) { assertSignedURLRefusal(t, row, token) })
	}
	for _, token := range urlFailureTokens(t) {
		if !seen[token] {
			t.Errorf("no refused signedurl row records %q", token)
		}
	}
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

// TestRefusalError_WithoutAnErrorNamesItsToken requires a RefusalError built with no
// Err to report its token as its message instead of failing.
func TestRefusalError_WithoutAnErrorNamesItsToken(t *testing.T) {
	err := &helpers.RefusalError{Reason: "expired"}
	if got, want := err.Error(), "helpers: refused: expired"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if got := helpers.RefusalReason(err); got != "expired" {
		t.Errorf("RefusalReason = %q, want expired", got)
	}
}

// TestRefusalReason_IsEmptyForNoRefusal requires RefusalReason to report no token for a
// nil error, for an error that is not a refusal, and for a wrapped one either.
func TestRefusalReason_IsEmptyForNoRefusal(t *testing.T) {
	plain := errors.New("not a refusal")
	for _, err := range []error{nil, plain, errors.Join(plain, errors.New("still not"))} {
		if got := helpers.RefusalReason(err); got != "" {
			t.Errorf("RefusalReason(%v) = %q, want empty", err, got)
		}
	}
}

// TestRefusalReason_ReadsARefusalACallerWrapped requires RefusalReason to find the token
// of a refusal that a caller wrapped in its own error.
func TestRefusalReason_ReadsARefusalACallerWrapped(t *testing.T) {
	_, pub := harness.Key(t, "helpers/TestRefusalReason_ReadsARefusalACallerWrapped/1").Pair()
	_, refused := helpers.VerifyURLEd25519("https://cdn.example/d?kid=k&sig=AAAA", pub, time.Unix(1, 0))
	wrapped := fmt.Errorf("fetching the document: %w", refused)
	if got := helpers.RefusalReason(wrapped); got != string(helpers.URLMissingExpiry) {
		t.Errorf("RefusalReason(wrapped) = %q, want %q", got, helpers.URLMissingExpiry)
	}
}

// TestRefusalReason_ReadsTheFirstRefusalInTheChain requires RefusalReason to read the
// token of the first RefusalError in a chain, however deep.
func TestRefusalReason_ReadsTheFirstRefusalInTheChain(t *testing.T) {
	inner := &helpers.RefusalError{Reason: "scheme_refused", Err: errors.New("refused")}
	outer := fmt.Errorf("read: %w", &helpers.RefusalError{Reason: "address_refused", Err: inner})
	if got := helpers.RefusalReason(fmt.Errorf("face: %w", outer)); got != "address_refused" {
		t.Errorf("RefusalReason = %q, want the first token in the chain, address_refused", got)
	}
}
