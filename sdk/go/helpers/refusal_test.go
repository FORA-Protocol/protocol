package helpers_test

import (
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
	_, refused := helpers.VerifyURLEd25519("https://cdn.example/d?exp=1700000300&kid=k", pub, time.Unix(1, 0))
	wrapped := fmt.Errorf("fetching the document: %w", refused)
	if got := helpers.RefusalReason(wrapped); got != string(helpers.URLMissingSignature) {
		t.Errorf("RefusalReason(wrapped) = %q, want %q", got, helpers.URLMissingSignature)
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
