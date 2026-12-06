package helpers_test

// Go replay of testdata/licenseterm-vectors.json through the PUBLIC faces.
//
// The emitter derives the corpus from the same faces, so this file is not what
// catches a Go regression — the emitter's drift gate is. It exists so the Go
// side reads the corpus the way the two ports do: by name, column by column,
// through the exported API, which is what the corpus-contract gate holds all three
// languages to.

import (
	"encoding/json"
	"errors"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

type corpusFinding struct {
	Rule    string `json:"rule"`
	Path    string `json:"path"`
	Token   string `json:"token"`
	Message string `json:"message"`
}

type licenseTermCorpus struct {
	Fold []struct {
		Name      string `json:"name"`
		Kind      string `json:"kind"`
		Token     string `json:"token"`
		Canonical string `json:"canonical"`
	} `json:"fold"`
	Normalize []struct {
		Name       string          `json:"name"`
		Term       json.RawMessage `json:"term"`
		Normalized json.RawMessage `json:"normalized"`
	} `json:"normalize"`
	Known []struct {
		Name  string `json:"name"`
		Kind  string `json:"kind"`
		Token string `json:"token"`
		Known bool   `json:"known"`
	} `json:"known"`
	Validate []struct {
		Name     string          `json:"name"`
		Term     json.RawMessage `json:"term"`
		Outcome  string          `json:"outcome"`
		Finding  *corpusFinding  `json:"finding"`
		Warnings []corpusFinding `json:"warnings"`
	} `json:"validate"`
	Entry []struct {
		Name                string          `json:"name"`
		Entry               json.RawMessage `json:"entry"`
		Outcome             string          `json:"outcome"`
		StructuralViolation bool            `json:"structural_violation"`
		CrossFieldRules     []string        `json:"cross_field_rules"`
		TermRules           []corpusFinding `json:"term_rules"`
		Warnings            []corpusFinding `json:"warnings"`
	} `json:"entry"`
}

func loadLicenseTermCorpus(t *testing.T) licenseTermCorpus {
	t.Helper()
	var c licenseTermCorpus
	if err := vectorio.Load("testdata/licenseterm-vectors.json", &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Fold) == 0 || len(c.Normalize) == 0 || len(c.Known) == 0 || len(c.Validate) == 0 || len(c.Entry) == 0 {
		t.Fatal("corpus has an empty list — a replay over nothing passes vacuously")
	}
	return c
}

func kindOf(t *testing.T, name string) forav1.RestrictionKind {
	t.Helper()
	n, ok := forav1.RestrictionKind_value[name]
	if !ok {
		t.Fatalf("unknown RestrictionKind %q in corpus", name)
	}
	return forav1.RestrictionKind(n)
}

func findingsOf(ws []helpers.RuleWarning) []corpusFinding {
	out := make([]corpusFinding, 0, len(ws))
	for _, w := range ws {
		out = append(out, corpusFinding{Rule: w.Rule, Path: w.Path, Token: w.Token, Message: w.Message})
	}
	return out
}

func sameFindings(a, b []corpusFinding) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestLicenseTermCorpus_Fold(t *testing.T) {
	for _, v := range loadLicenseTermCorpus(t).Fold {
		if got := helpers.CanonicalRestrictionToken(kindOf(t, v.Kind), v.Token); got != v.Canonical {
			t.Errorf("%s: CanonicalRestrictionToken(%s, %q) = %q, want %q", v.Name, v.Kind, v.Token, got, v.Canonical)
		}
	}
}

func TestLicenseTermCorpus_Normalize(t *testing.T) {
	for _, v := range loadLicenseTermCorpus(t).Normalize {
		var term, want forav1.LicenseTerm
		if err := protojson.Unmarshal(v.Term, &term); err != nil {
			t.Fatalf("%s: decode term: %v", v.Name, err)
		}
		if err := protojson.Unmarshal(v.Normalized, &want); err != nil {
			t.Fatalf("%s: decode normalized: %v", v.Name, err)
		}
		helpers.NormalizeLicenseTerm(&term)
		got, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&term)
		wantJSON, _ := protojson.MarshalOptions{UseProtoNames: true}.Marshal(&want)
		if string(got) != string(wantJSON) {
			t.Errorf("%s: normalized = %s, want %s", v.Name, got, wantJSON)
		}
	}
}

func TestLicenseTermCorpus_Known(t *testing.T) {
	for _, v := range loadLicenseTermCorpus(t).Known {
		if got := helpers.KnownRestrictionToken(kindOf(t, v.Kind), v.Token); got != v.Known {
			t.Errorf("%s: KnownRestrictionToken(%s, %q) = %v, want %v", v.Name, v.Kind, v.Token, got, v.Known)
		}
	}
}

func TestLicenseTermCorpus_Validate(t *testing.T) {
	for _, v := range loadLicenseTermCorpus(t).Validate {
		var term forav1.LicenseTerm
		if err := protojson.Unmarshal(v.Term, &term); err != nil {
			t.Fatalf("%s: decode term: %v", v.Name, err)
		}
		warnings, err := helpers.ValidateLicenseTerm(&term)
		if got := vectorio.Outcome(helpers.RefusalReason(err)); got != v.Outcome {
			t.Errorf("%s: outcome = %s, want %s", v.Name, got, v.Outcome)
		}
		assertTermFinding(t, v.Name, v.Finding, err)
		if got := findingsOf(warnings); !sameFindings(got, v.Warnings) {
			t.Errorf("%s: warnings = %+v, want %+v", v.Name, got, v.Warnings)
		}
	}
}

// assertTermFinding holds the violation err carries to the finding the row records, and no
// violation to none.
func assertTermFinding(t *testing.T, name string, want *corpusFinding, err error) {
	t.Helper()
	if want == nil {
		if err != nil {
			t.Errorf("%s: unexpected violation %v", name, err)
		}
		return
	}
	var rv *helpers.RuleViolation
	if !errors.As(err, &rv) {
		t.Errorf("%s: want violation %+v, got err=%v", name, *want, err)
		return
	}
	got := corpusFinding{Rule: rv.Rule, Path: rv.Path, Token: rv.Token, Message: rv.Message}
	if got != *want {
		t.Errorf("%s: violation = %+v, want %+v", name, got, *want)
	}
}

// corpusTermRuleIDs is the set of ids ValidateLicenseTerm can return as a violation,
// read out of the corpus's own per-term list rather than listed here: an ingest-tier
// reject IS an id that list can carry as a violation. Reading them beats restating
// them, the same trade the cross-field set already makes — a classification written
// down twice is a classification that can disagree with itself.
func corpusTermRuleIDs(t *testing.T, c licenseTermCorpus) map[string]bool {
	t.Helper()
	ids := map[string]bool{}
	for _, v := range c.Validate {
		if v.Finding != nil {
			ids[v.Finding.Rule] = true
		}
	}
	// Guard the guard. A derivation that stopped reading the column would leave an
	// empty set here and quietly move every term reject into the structural bucket,
	// where the entry assertions would still pass. Both long-standing ids are
	// reachable from that list, so requiring them pins that it is still being read.
	for _, want := range []string{helpers.RulePricingUnitRegistered, helpers.RuleQuotaMetricRegistered} {
		if !ids[want] {
			t.Fatalf("the per-term list carries no %q — the column this classification is derived from has moved", want)
		}
	}
	return ids
}

func TestLicenseTermCorpus_Entry(t *testing.T) {
	corpus := loadLicenseTermCorpus(t)
	ids := entryRuleIDs{crossField: helpers.CrossFieldRuleIDsForTest(t), term: corpusTermRuleIDs(t, corpus)}
	for _, v := range corpus.Entry {
		var entry forav1.ResourceEntry
		if err := protojson.Unmarshal(v.Entry, &entry); err != nil {
			t.Fatalf("%s: decode entry: %v", v.Name, err)
		}
		verdict := helpers.ValidateResourceEntry(&entry)
		if got := vectorio.Outcome(verdict.Reason()); got != v.Outcome {
			t.Errorf("%s: outcome = %s, want %s (violations %+v)", v.Name, got, v.Outcome, verdict.Violations)
		}
		got := ids.classify(verdict.Violations)
		if got.structural != v.StructuralViolation {
			t.Errorf("%s: structural = %v, want %v", v.Name, got.structural, v.StructuralViolation)
		}
		if !sameStrings(got.crossField, v.CrossFieldRules) {
			t.Errorf("%s: cross_field_rules = %v, want %v", v.Name, got.crossField, v.CrossFieldRules)
		}
		if !sameFindings(got.termRules, v.TermRules) {
			t.Errorf("%s: term_rules = %+v, want %+v", v.Name, got.termRules, v.TermRules)
		}
		if warnings := findingsOf(verdict.Warnings); !sameFindings(warnings, v.Warnings) {
			t.Errorf("%s: warnings = %+v, want %+v", v.Name, warnings, v.Warnings)
		}
	}
}

// entryRuleIDs are the ids that tell a violation's tier.
type entryRuleIDs struct{ crossField, term map[string]bool }

// entryViolations are an entry's violations at the three strengths the corpus records.
type entryViolations struct {
	structural bool
	crossField []string
	termRules  []corpusFinding
}

// classify classifies the way the emitter does: cross-field ids come from the
// descriptor, term rules are whole findings, and what is left is field-level and only
// counted.
func (ids entryRuleIDs) classify(violations []helpers.RuleViolation) entryViolations {
	out := entryViolations{crossField: []string{}, termRules: []corpusFinding{}}
	for _, viol := range violations {
		switch {
		case ids.term[viol.Rule]:
			out.termRules = append(
				out.termRules,
				corpusFinding{Rule: viol.Rule, Path: viol.Path, Token: viol.Token, Message: viol.Message},
			)
		case ids.crossField[viol.Rule]:
			out.crossField = append(out.crossField, viol.Rule)
		default:
			out.structural = true
		}
	}
	return out
}
