package vectorio_test

import (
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

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// The forbidigo rule in .golangci.yml refuses, in the Go SDK's tests and in every Go file
// of vectorio, the identifiers through which a test could read a switch (ADR-002 rule
// 7) and the primitives a test takes from the harness instead (ADR-005). Its entries
// hold a pattern, and a msg only where it names the harness concept to take, so forbidigo
// names the pattern that matched in every report, or the identifier the msg starts with.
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
	// Exempt are the reads in the harness package's own tests, which the rule leaves out.
	Exempt []plantRead `json:"exempt"`
	// Depguard are the imports of the harness by production code that depguard reports.
	Depguard []plantRead `json:"depguard"`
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
	errKeys     = errors.New("want the key pattern, and the key msg at most")
	errShape    = errors.New(`want the pattern ^pkg\.Name$, ^pkg\.Type\.Method$ or ^pkg\..+$`)
	errMsg      = errors.New("want a msg that starts with the identifier the pattern names, then a colon")
	errRepeat   = errors.New("want each pattern in one entry only")
	entryShapes = []*regexp.Regexp{
		regexp.MustCompile(`^\^[a-z][a-z0-9]*\\\.[A-Z][A-Za-z0-9]*\$$`),
		regexp.MustCompile(`^\^[a-z][a-z0-9]*\\\.[A-Z][A-Za-z0-9]*\\\.[A-Z][A-Za-z0-9]*\$$`),
		regexp.MustCompile(`^\^[a-z][a-z0-9]*\\\.\.\+\$$`),
	}
)

// entryPattern returns a forbid entry's pattern. An entry holds a pattern, which names
// one identifier, ^pkg\.Name$, one method, ^pkg\.Type\.Method$, or every identifier of a
// package, ^pkg\..+$, and may hold a msg. forbidigo matches the package's name, so pkg is
// a name, not an import path. A msg starts with the identifier its pattern names and a
// colon, so that a report which carries the msg and not the pattern still names it.
func entryPattern(entry map[string]string) (string, error) {
	keys := slices.Sorted(maps.Keys(entry))
	if !slices.Equal(keys, []string{"pattern"}) && !slices.Equal(keys, []string{"msg", "pattern"}) {
		return "", fmt.Errorf("forbid entry has the keys %v: %w", keys, errKeys)
	}
	pattern := entry["pattern"]
	if !slices.ContainsFunc(entryShapes, func(re *regexp.Regexp) bool { return re.MatchString(pattern) }) {
		return "", fmt.Errorf("forbid pattern %s: %w", pattern, errShape)
	}
	if msg, ok := entry["msg"]; ok {
		ident := strings.NewReplacer(`\.`, ".", "^", "", "$", "").Replace(pattern)
		if !strings.HasPrefix(msg, ident+": ") {
			return "", fmt.Errorf("forbid msg %q for %s: %w", msg, pattern, errMsg)
		}
	}
	return pattern, nil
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

// forbidEntries returns the forbid entries of .golangci.yml.
func forbidEntries(t *testing.T) []map[string]string {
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
	return forbid
}

func forbidPatterns(t *testing.T) []string {
	t.Helper()
	out, err := entryPatterns(forbidEntries(t))
	if err != nil {
		t.Error(err)
	}
	return out
}

func loadPlants(t *testing.T) plantsFile {
	t.Helper()
	var plants plantsFile
	if err := vectorio.Load(filepath.Join("testdata", "forbidigo-plants.json"), &plants); err != nil {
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
	for _, n := range slices.Concat(plants.Negatives, plants.Exempt) {
		if !slices.Contains(entries, n.Pattern) {
			t.Errorf("the negative in %s names %s, which is no forbid entry", n.Path, n.Pattern)
		}
	}
}

// TestEveryHarnessPrimitiveHasAnExemptRead holds the harness exemption to a plant for
// each primitive: an entry that names the concept to take (it has a msg) is one the
// harness package's own tests use, so a planted read of it in the harness's tests is
// reported once the exemption is removed.
func TestEveryHarnessPrimitiveHasAnExemptRead(t *testing.T) {
	plants := loadPlants(t)
	exempt := map[string]bool{}
	for _, e := range plants.Exempt {
		exempt[e.Pattern] = true
	}
	for _, entry := range forbidEntries(t) {
		if _, ok := entry["msg"]; ok && !exempt[entry["pattern"]] {
			t.Errorf("no planted read in the harness's tests is matched by the forbid entry %s", entry["pattern"])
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
		if !slices.ContainsFunc(slices.Concat(plants.Findings, plants.Negatives, plants.Exempt, plants.Depguard), in) &&
			!strings.HasSuffix(path, "ok_test.go") && !strings.HasSuffix(path, "harness.go") {
			t.Errorf("%s holds no finding, negative, exempt read or depguard import", path)
		}
	}
	for _, r := range slices.Concat(plants.Findings, plants.Negatives, plants.Exempt, plants.Depguard) {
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
	for _, r := range slices.Concat(plants.Findings, plants.Negatives, plants.Exempt) {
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
		{map[string]string{"pattern": `^os\.Getenv$`, "msg": "m"}, errMsg},
		{map[string]string{"pattern": `^os\.Getenv$`, "msg": "net.Listen: take a peer"}, errMsg},
		{map[string]string{"pattern": `^os\.Getenv$`, "pkg": "^os$"}, errKeys},
		{map[string]string{"pkg": "^syscall$"}, errKeys},
		{map[string]string{"Pattern": `^os\.Getenv$`}, errKeys},
	} {
		if p, err := entryPattern(c.entry); !errors.Is(err, c.want) {
			t.Errorf("entryPattern(%v) = %q, %v; want the error %v", c.entry, p, err, c.want)
		}
	}
}

func TestAForbidEntryWithAMsgThatNamesItsIdentifierIsAccepted(t *testing.T) {
	for _, entry := range []map[string]string{
		{"pattern": `^httptest\.NewServer$`, "msg": "httptest.NewServer: take a peer"},
		{"pattern": `^testing\.T\.Setenv$`, "msg": "testing.T.Setenv: set no environment"},
		{"pattern": `^os\.Getenv$`},
	} {
		if p, err := entryPattern(entry); err != nil {
			t.Errorf("entryPattern(%v) = %q, %v; want no error", entry, p, err)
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
