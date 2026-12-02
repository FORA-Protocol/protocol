// Package vectorio holds the byte semantics of a committed conformance corpus.
//
// Every emitter renders a corpus the same way and compares it the same way, and the
// bytes are the contract: a corpus is committed, so an emitter that indented
// differently or dropped the trailing newline would rewrite the whole file and
// report the change as drift. Those semantics lived in one package's test files and
// were re-inlined by the emitter in another, because Go cannot reach a _test.go
// helper across a package boundary.
//
// An emitter only compares, and it does so through Require. When the committed corpus
// differs from what the emitter renders, Check writes the rendering beside it, as
// <corpus>.got, and Require reports the mismatch without stopping the test, so one
// run leaves a .got file beside every stale corpus. scripts/vectors.sh runs the
// emitters and moves each .got file over its corpus.
package vectorio

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

// Accepted is the corpus outcome of a call that did not refuse.
const Accepted = "accepted"

// refusedPrefix starts the corpus outcome of a call that refused; the token follows.
const refusedPrefix = "refused:"

// Outcome is a corpus row's outcome in the one format every corpus states its
// decision in (ADR-002 rule 3): Accepted for an empty refusal token, otherwise
// "refused:<token>". A caller that holds an error passes the token the SDK reports for
// it (helpers.RefusalReason), and refuses an error that carries none, which this format
// cannot state.
func Outcome(token string) string {
	if token == "" {
		return Accepted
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
	got, err := os.ReadFile(path) //nolint:gosec // a path this package's callers own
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
