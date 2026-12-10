// Package vectorio holds the test code that the Go SDK's tests in more than one package
// share: reading, rendering and comparing a committed conformance corpus, and the rows
// and fixtures those tests build on. The shared code is in non-test files, because a
// test cannot import a _test.go file of another package.
package vectorio

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Accepted is the corpus outcome of a call that did not refuse.
const Accepted = "accepted"

// refusedPrefix starts the corpus outcome of a call that refused; the token follows.
const refusedPrefix = "refused:"

// Outcome is a corpus row's outcome in the one format every corpus states its
// decision in (ADR-002 rule 3): Accepted for an empty refusal token, otherwise
// "refused:<token>". A caller that holds an error uses OutcomeOf, which refuses an error
// that carries no token, as this format cannot state one.
func Outcome(token string) string {
	if token == "" {
		return Accepted
	}
	return refusedPrefix + token
}

// OutcomeOf is the corpus outcome of a call that ended in err, for the row name: Accepted
// for nil, otherwise "refused:" and the token reason reads from err. Any failure is a
// refusal, so a failure that carries no token fails tb, because no row can state it, and
// renders as "refused:", which matches no row. reason is the SDK's token reader,
// helpers.RefusalReason, passed in because the helpers package's own tests import this
// package, which therefore cannot import helpers.
func OutcomeOf(tb testing.TB, name string, err error, reason func(error) string) string {
	tb.Helper()
	if err == nil {
		return Accepted
	}
	token := reason(err)
	if token == "" {
		tb.Fatalf("%s: the call failed with no refusal token: %v", name, err)
	}
	return refusedPrefix + token
}

// RefusalOf reads an outcome Outcome wrote: the refusal token of "refused:<token>",
// "" for Accepted, and an error for any other value.
func RefusalOf(outcome string) (string, error) {
	if outcome == Accepted {
		return "", nil
	}
	token, ok := strings.CutPrefix(outcome, refusedPrefix)
	if !ok || token == "" {
		return "", fmt.Errorf("outcome %q is neither accepted nor refused:<token>", outcome)
	}
	return token, nil
}

// GotSuffix names the file Check writes beside a corpus its emitter no longer matches.
const GotSuffix = ".got"

// gotPerm is the mode of a .got file: a local, untracked rendering.
const gotPerm = 0o600

// Marshal renders v the way every corpus Go renders is written: two-space indent and
// exactly one trailing newline.
func Marshal(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Pointer names a row in the one pointer format (ADR-002 rule 5): the corpus's registry
// id, "#", and the row's value of the registry's row key.
func Pointer(corpus, row string) string {
	return corpus + "#" + row
}

// Check compares the corpus committed at path with what v renders to.
//
// On a match it removes a .got file left beside the corpus by an earlier mismatch,
// and returns nil. On a mismatch, or when the corpus cannot be read, it writes the
// rendering to path+GotSuffix and returns an error that names that file.
func Check(path string, v any) error {
	want, err := Marshal(v)
	if err != nil {
		return fmt.Errorf("render %s: %w", path, err)
	}
	got, err := os.ReadFile(filepath.Clean(path))
	if err == nil && string(got) == string(want) {
		return removeGot(path)
	}
	mismatch := fmt.Errorf("%s differs from what its emitter renders", path)
	if err != nil {
		mismatch = fmt.Errorf("cannot read %s: %w", path, err)
	}
	if err := os.WriteFile(path+GotSuffix, want, gotPerm); err != nil {
		return fmt.Errorf("%w, and writing %s failed: %w", mismatch, path+GotSuffix, err)
	}
	return fmt.Errorf("%w; the emitter's rendering is in %s: "+
		"run scripts/vectors.sh to move it into place", mismatch, path+GotSuffix)
}

// Require is the last step of every emitter: it reports through tb when the corpus
// committed at path differs from what v renders to (see Check), and lets the test go
// on, so an emitter that checks several corpora leaves a .got file beside each stale
// one in a single run.
func Require(tb testing.TB, path string, v any) {
	tb.Helper()
	if err := Check(path, v); err != nil {
		tb.Error(err)
	}
}

// removeGot removes the .got file an earlier mismatch left beside the corpus at path.
func removeGot(path string) error {
	if err := os.Remove(path + GotSuffix); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale %s: %w", path+GotSuffix, err)
	}
	return nil
}

// Load decodes the JSON file at path into v.
func Load(path string, v any) error {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	return nil
}
