package vectorio_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// The forbidigo rule in .golangci.yml refuses, in the Go SDK's tests and in vectorio.go,
// the identifiers through which a test could read a switch (ADR-002 rule 7). Its entries
// hold only a pattern, so forbidigo names the pattern that matched in every report.
// testdata/forbidigo-plants.json plants a module and lists the reads forbidigo reports on
// it; what scripts/gates/test_forbidigo_rule.py checks with the pinned tool is stated in
// its docstring. These tests read the rule with a YAML library and hold it to the
// fixture: every entry holds only a pattern that names one identifier or one whole
// package, and no pattern repeats; the patterns the findings name are exactly the
// entries; every planted Go file holds a finding or a negative; and no read, a path,
// line and column, is listed twice. forbidigo reports a read once for each entry that
// matches it, so two rows at one read under two patterns mean two entries overlap; two
// rows under one pattern are one row written twice. golangci-lint merges reports with
// the same position, linter and message, so it reports a repeated entry once, and the
// repeat is refused from the config instead.

// golangciConfig is the part of .golangci.yml that holds the forbidigo rule.
type golangciConfig struct {
	Linters struct {
		Settings struct {
			Forbidigo struct {
				Forbid []map[string]string `yaml:"forbid"`
			} `yaml:"forbidigo"`
		} `yaml:"settings"`
	} `yaml:"linters"`
}

// plantsFile is the part of testdata/forbidigo-plants.json these tests read.
type plantsFile struct {
	Files     map[string]string `json:"files"`
	Findings  []plantRead       `json:"findings"`
	Negatives []plantRead       `json:"negatives"`
}

// plantRead is one read in the planted module and the pattern forbidigo names for it.
type plantRead struct {
	Path     string `json:"path"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
	Reported string `json:"reported"`
	Pattern  string `json:"pattern"`
}

var (
	errKeys     = errors.New("want exactly the key pattern")
	errShape    = errors.New(`want the pattern ^pkg\.Name$ or ^pkg\..+$`)
	errRepeat   = errors.New("want each pattern in one entry only")
	entryShapes = []*regexp.Regexp{
		regexp.MustCompile(`^\^[a-z][a-z0-9]*\\\.[A-Z][A-Za-z0-9]*\$$`),
		regexp.MustCompile(`^\^[a-z][a-z0-9]*\\\.\.\+\$$`),
	}
)

// entryPattern returns a forbid entry's pattern. An entry holds only a pattern, which
// names one identifier, ^pkg\.Name$, or every identifier of a package, ^pkg\..+$.
// forbidigo matches the package's name, so pkg is a name, not an import path.
func entryPattern(entry map[string]string) (string, error) {
	if keys := slices.Sorted(maps.Keys(entry)); !slices.Equal(keys, []string{"pattern"}) {
		return "", fmt.Errorf("forbid entry has the keys %v: %w", keys, errKeys)
	}
	if !slices.ContainsFunc(entryShapes, func(re *regexp.Regexp) bool { return re.MatchString(entry["pattern"]) }) {
		return "", fmt.Errorf("forbid pattern %s: %w", entry["pattern"], errShape)
	}
	return entry["pattern"], nil
}

// entryPatterns returns the patterns of the forbid entries, refusing an entry of another
// shape and a pattern an earlier entry holds.
func entryPatterns(forbid []map[string]string) ([]string, error) {
	out := make([]string, 0, len(forbid))
	var errs []error
	for i, entry := range forbid {
		p, err := entryPattern(entry)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("forbid entry %d: %w", i, err))
		case slices.Contains(out, p):
			errs = append(errs, fmt.Errorf("forbid entry %d, %s: %w", i, p, errRepeat))
		default:
			out = append(out, p)
		}
	}
	return out, errors.Join(errs...)
}

func forbidPatterns(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", ".golangci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg golangciConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	forbid := cfg.Linters.Settings.Forbidigo.Forbid
	if len(forbid) == 0 {
		t.Fatal(".golangci.yml has no forbidigo forbid entry")
	}
	out, err := entryPatterns(forbid)
	if err != nil {
		t.Error(err)
	}
	return out
}

func loadPlants(t *testing.T) plantsFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "forbidigo-plants.json"))
	if err != nil {
		t.Fatal(err)
	}
	var plants plantsFile
	if err := json.Unmarshal(raw, &plants); err != nil {
		t.Fatal(err)
	}
	if len(plants.Findings) == 0 || len(plants.Negatives) == 0 {
		t.Fatal("testdata/forbidigo-plants.json needs findings and negatives")
	}
	return plants
}

func TestTheFindingsNameExactlyTheForbidEntries(t *testing.T) {
	entries, plants := forbidPatterns(t), loadPlants(t)
	named := map[string]bool{}
	for _, f := range plants.Findings {
		named[f.Pattern] = true
	}
	for _, p := range entries {
		if !named[p] {
			t.Errorf("no planted finding is matched by the forbid entry %s", p)
		}
	}
	for p := range named {
		if !slices.Contains(entries, p) {
			t.Errorf("a planted finding names %s, which is no forbid entry", p)
		}
	}
	for _, n := range plants.Negatives {
		if !slices.Contains(entries, n.Pattern) {
			t.Errorf("the negative in %s names %s, which is no forbid entry", n.Path, n.Pattern)
		}
	}
}

func TestEveryPlantedGoFileHoldsAFindingOrANegative(t *testing.T) {
	plants := loadPlants(t)
	for path := range plants.Files {
		if !strings.HasSuffix(path, ".go") {
			continue
		}
		in := func(r plantRead) bool { return r.Path == path }
		if !slices.ContainsFunc(plants.Findings, in) && !slices.ContainsFunc(plants.Negatives, in) {
			t.Errorf("%s holds neither a finding nor a negative", path)
		}
	}
	for _, r := range slices.Concat(plants.Findings, plants.Negatives) {
		if _, ok := plants.Files[r.Path]; !ok {
			t.Errorf("a read names %s, which the fixture does not plant", r.Path)
		}
	}
}

func TestNoPlantedReadIsReportedTwice(t *testing.T) {
	plants := loadPlants(t)
	type read struct {
		path         string
		line, column int
	}
	seen := map[read]string{}
	for _, r := range slices.Concat(plants.Findings, plants.Negatives) {
		at := read{r.Path, r.Line, r.Column}
		switch p, ok := seen[at]; {
		case ok && p == r.Pattern:
			t.Errorf("%s:%d:%d %s under %s is listed twice in the fixture",
				r.Path, r.Line, r.Column, r.Reported, p)
		case ok:
			t.Errorf("%s:%d:%d %s is reported for %s and %s: two forbid entries match it",
				r.Path, r.Line, r.Column, r.Reported, p, r.Pattern)
		}
		seen[at] = r.Pattern
	}
}

func TestAForbidEntryOfAnotherShapeIsRefused(t *testing.T) {
	for _, c := range []struct {
		entry map[string]string
		want  error
	}{
		{map[string]string{"pattern": `^(os|syscall)\.Environ$`}, errShape},
		{map[string]string{"pattern": `^os\.Get.*$`}, errShape},
		{map[string]string{"pattern": `os\.Getenv`}, errShape},
		{map[string]string{"pattern": `^math/rand\.Intn$`}, errShape},
		{map[string]string{"pattern": `^os\.Getenv$`, "msg": "m"}, errKeys},
		{map[string]string{"pattern": `^os\.Getenv$`, "pkg": "^os$"}, errKeys},
		{map[string]string{"pkg": "^syscall$"}, errKeys},
		{map[string]string{"Pattern": `^os\.Getenv$`}, errKeys},
	} {
		if p, err := entryPattern(c.entry); !errors.Is(err, c.want) {
			t.Errorf("entryPattern(%v) = %q, %v; want the error %v", c.entry, p, err, c.want)
		}
	}
}

func TestARepeatedForbidEntryIsRefused(t *testing.T) {
	getenv := map[string]string{"pattern": `^os\.Getenv$`}
	args := map[string]string{"pattern": `^os\.Args$`}
	if p, err := entryPatterns([]map[string]string{getenv, args, getenv}); !errors.Is(err, errRepeat) {
		t.Errorf("entryPatterns with a repeated entry = %q, %v; want the error %v", p, err, errRepeat)
	}
	if p, err := entryPatterns([]map[string]string{getenv, args}); err != nil {
		t.Errorf("entryPatterns with distinct entries = %q, %v; want no error", p, err)
	}
}
