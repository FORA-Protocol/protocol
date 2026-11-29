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

func TestRefusalReadsBackWhatOutcomeRenders(t *testing.T) {
	if token, ok := vectorio.Refusal(vectorio.Outcome(errors.New("refused"), "expired")); !ok || token != "expired" {
		t.Errorf("Refusal(Outcome(err, expired)) = %q, %v; want expired, true", token, ok)
	}
	if token, ok := vectorio.Refusal(vectorio.Outcome(nil, "")); ok || token != vectorio.Accepted {
		t.Errorf("Refusal(accepted) = %q, %v; want the outcome back and false", token, ok)
	}
}

func TestPointerNamesARowInTheOnePointerFormat(t *testing.T) {
	if got := vectorio.Pointer("signedurl", "expired"); got != "signedurl#expired" {
		t.Errorf("Pointer = %q, want signedurl#expired", got)
	}
}
