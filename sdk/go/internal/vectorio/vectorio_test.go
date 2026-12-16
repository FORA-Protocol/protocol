package vectorio_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

type corpus struct {
	Vectors []string `json:"vectors"`
}

var sample = corpus{Vectors: []string{"a", "b"}}

// writeCorpus commits v at a fresh path and returns the path.
func writeCorpus(t *testing.T, v any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sample-vectors.json")
	b, err := vectorio.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCheckPassesOnAMatchAndRemovesAStaleGotFile(t *testing.T) {
	path := writeCorpus(t, sample)
	got := path + vectorio.GotSuffix
	if err := os.WriteFile(got, []byte("left by an earlier mismatch\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := vectorio.Check(path, sample); err != nil {
		t.Fatalf("Check on a matching corpus = %v, want nil", err)
	}
	if _, err := os.Stat(got); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a match left %s in place (stat: %v)", got, err)
	}
}

func TestCheckFailsOnAMismatchAndWritesTheRenderingBesideTheCorpus(t *testing.T) {
	path := writeCorpus(t, corpus{Vectors: []string{"old"}})
	committed := readFile(t, path)
	err := vectorio.Check(path, sample)
	got := path + vectorio.GotSuffix
	if err == nil || !strings.Contains(err.Error(), got) {
		t.Fatalf("Check on a stale corpus = %v, want an error naming %s", err, got)
	}
	want, mErr := vectorio.Marshal(sample)
	if mErr != nil {
		t.Fatal(mErr)
	}
	if readFile(t, got) != string(want) {
		t.Fatalf("%s does not hold the emitter's rendering", got)
	}
	if readFile(t, path) != committed {
		t.Fatal("Check changed the committed corpus")
	}
}

func TestCheckFailsOnAMissingCorpusAndWritesTheRendering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent-vectors.json")
	err := vectorio.Check(path, sample)
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "cannot read "+path) {
		t.Fatalf("Check on a missing corpus = %v, want the read error for %s", err, path)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Check created the committed corpus %s", path)
	}
	want, mErr := vectorio.Marshal(sample)
	if mErr != nil {
		t.Fatal(mErr)
	}
	if readFile(t, path+vectorio.GotSuffix) != string(want) {
		t.Fatal("the rendering left for a missing corpus is not the emitter's")
	}
}

func TestCheckKeepsTheReadErrorWhenTheRenderingCannotBeWritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "no-such-dir", "absent-vectors.json")
	err := vectorio.Check(path, sample)
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "cannot read "+path) ||
		!strings.Contains(err.Error(), "writing "+path+vectorio.GotSuffix+" failed") {
		t.Fatalf("Check = %v, want the read error and the failed write of the rendering", err)
	}
}

// recorder is a testing.TB that records Error calls instead of failing the test.
type recorder struct {
	testing.TB
	errs []string
}

func (r *recorder) Helper() {}

func (r *recorder) Error(args ...any) { r.errs = append(r.errs, fmt.Sprint(args...)) }

// Fatalf records the failure; the caller under test goes on, which a test of a helper
// that fails tb can only observe this way.
func (r *recorder) Fatalf(format string, args ...any) {
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

func TestRequireReportsEveryStaleCorpusAndGoesOn(t *testing.T) {
	stale := []string{writeCorpus(t, corpus{Vectors: []string{"old"}}), writeCorpus(t, corpus{})}
	fresh := writeCorpus(t, sample)
	r := &recorder{TB: t}
	for _, path := range append(stale, fresh) {
		vectorio.Require(r, path, sample)
	}
	if len(r.errs) != len(stale) {
		t.Fatalf("Require reported %d errors, want one per stale corpus (%d): %q", len(r.errs), len(stale), r.errs)
	}
	for i, path := range stale {
		if !strings.Contains(r.errs[i], path+vectorio.GotSuffix) {
			t.Errorf("error %d = %q, want it to name %s", i, r.errs[i], path+vectorio.GotSuffix)
		}
		if _, err := os.Stat(path + vectorio.GotSuffix); err != nil {
			t.Errorf("no rendering beside the stale corpus %s: %v", path, err)
		}
	}
}

func TestRefusalOfReadsBackWhatOutcomeRenders(t *testing.T) {
	if token, err := vectorio.RefusalOf(vectorio.Outcome("expired")); err != nil || token != "expired" {
		t.Errorf("RefusalOf(Outcome(expired)) = %q, %v; want expired, nil", token, err)
	}
	if token, err := vectorio.RefusalOf(vectorio.Outcome("")); err != nil || token != "" {
		t.Errorf("RefusalOf(accepted) = %q, %v; want no token and nil", token, err)
	}
}

// tokenOf is a token reader that knows one refusal, errRefused, as "expired".
func tokenOf(err error) string {
	if errors.Is(err, errRefused) {
		return "expired"
	}
	return ""
}

var errRefused = errors.New("refused")

func TestOutcomeOfScoresEveryFailureAsARefusalThatMustCarryAToken(t *testing.T) {
	for _, c := range []struct {
		name   string
		err    error
		want   string
		failed bool
	}{
		{"returned", nil, vectorio.Accepted, false},
		{"refused", fmt.Errorf("wrapped: %w", errRefused), "refused:expired", false},
		{"tokenless", errors.New("a plain failure"), "refused:", true},
	} {
		r := &recorder{TB: t}
		if got := vectorio.OutcomeOf(r, c.name, c.err, tokenOf); got != c.want {
			t.Errorf("%s: OutcomeOf = %q, want %q", c.name, got, c.want)
		}
		if failed := len(r.errs) > 0; failed != c.failed {
			t.Errorf("%s: OutcomeOf failed tb = %v (%q), want %v", c.name, failed, r.errs, c.failed)
		}
	}
}

func TestPointerNamesARowInTheOnePointerFormat(t *testing.T) {
	if got := vectorio.Pointer("signedurl", "expired"); got != "signedurl#expired" {
		t.Errorf("Pointer = %q, want signedurl#expired", got)
	}
}
