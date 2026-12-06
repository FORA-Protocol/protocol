package music_test

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// The fora-music-v1 search filter keys are one file, schemas/music/v1/
// music-v1.search-filters.schema.json. The profile page renders its filter table from
// it. It has the form of a Broker deployment's filter vocabulary, although the SDK's
// registration-schema compiler refuses its patterns today (see
// TestFilterSchemaRegistrationCompilerVerdict). These tests read
// it through the published schemas.FS and hold it to the profile: the form a filter
// vocabulary takes, the key count the page states, the value formats of the offer
// schema, and the shared vectors.

const filtersURL = "https://fora-protocol.org/schemas/music/v1/" + "music-v1.search-filters.schema.json"

// filterKeyRe is the profile's key pattern: the music. namespace, then a snake_case
// field name.
var filterKeyRe = regexp.MustCompile(`^music\.[a-z][a-z0-9_]*$`)

// The keys a filter vocabulary may use at its top level: annotations, and the three
// that make it one flat object of keys.
var filterTopLevel = []string{
	"$schema",
	"$comment",
	"title",
	"description",
	"type",
	"properties",
	"additionalProperties",
}

// Keywords a filter vocabulary never uses, at any depth: it is one self-contained
// document, and a filter applies only when the agent sends it.
var filterForbidden = []string{"$id", "$ref", "$defs", "$anchor", "$dynamicRef", "$dynamicAnchor", "default"}

type filterProp struct {
	Description string            `json:"description"`
	Type        json.RawMessage   `json:"type"`
	Examples    []json.RawMessage `json:"examples"`
}

type filterDoc struct {
	Schema     string                `json:"$schema"`
	Type       string                `json:"type"`
	Additional *bool                 `json:"additionalProperties"`
	Properties map[string]filterProp `json:"properties"`
}

func loadFilters(t *testing.T) filterDoc {
	t.Helper()
	var doc filterDoc
	if err := json.Unmarshal(readFilters(t), &doc); err != nil {
		t.Fatalf("the filter schema is not JSON: %v", err)
	}
	if len(doc.Properties) == 0 {
		t.Fatal("the filter schema declares no key")
	}
	return doc
}

func compileFilters(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	return compileAt(t, c, filtersURL, readFilters(t))
}

// The file is a filter vocabulary in the form a Broker's deployment declares one: a
// draft 2020-12 object schema whose properties are the keys, each with a description,
// a type and examples, and no other key allowed.
func TestFilterSchemaIsAFlatFilterVocabulary(t *testing.T) {
	checkFilterKeywords(t)
	doc := loadFilters(t)
	if doc.Schema != "https://json-schema.org/draft/2020-12/schema" {
		t.Errorf("$schema = %q, want the draft 2020-12 dialect", doc.Schema)
	}
	if doc.Type != "object" || doc.Additional == nil || *doc.Additional {
		t.Errorf("want type object and additionalProperties false, got type %q", doc.Type)
	}
	for key, p := range doc.Properties {
		checkFilterKey(t, key, p)
	}
	compileFilters(t)
}

// checkFilterKeywords holds the keywords the file uses to those a filter vocabulary may.
func checkFilterKeywords(t *testing.T) {
	t.Helper()
	var top map[string]json.RawMessage
	decodeInto(t, readFilters(t), &top)
	for k := range top {
		if !slices.Contains(filterTopLevel, k) {
			t.Errorf("top-level keyword %q: a filter vocabulary constrains each key on its own", k)
		}
	}
	var tree any
	decodeInto(t, readFilters(t), &tree)
	for _, kw := range filterForbidden {
		if path := keywordPath(tree, kw, ""); path != "" {
			t.Errorf("uses %s at %s", kw, path)
		}
	}
}

func checkFilterKey(t *testing.T, key string, p filterProp) {
	t.Helper()
	if !filterKeyRe.MatchString(key) {
		t.Errorf("key %q does not match %s", key, filterKeyRe)
	}
	if strings.TrimSpace(p.Description) == "" || len(p.Type) == 0 || len(p.Examples) == 0 {
		t.Errorf("%s: needs a description, a type and examples", key)
	}
}

// keywordPath returns where kw is used as a key in node, or "". Values of data
// keywords are not schemas, so they are not searched.
func keywordPath(node any, kw, at string) string {
	children := map[string]any{}
	switch n := node.(type) {
	case map[string]any:
		if _, ok := n[kw]; ok {
			return at + "/" + kw
		}
		children = n
	case []any:
		for i, v := range n {
			children[strconv.Itoa(i)] = v
		}
	}
	for k, v := range children {
		if k == "examples" || k == "enum" || k == "const" {
			continue
		}
		if p := keywordPath(v, kw, at+"/"+k); p != "" {
			return p
		}
	}
	return ""
}

// The page's Field Summary states how many filter keys the profile defines; the file
// has that many.
func TestFilterSchemaHasTheKeyCountThePageStates(t *testing.T) {
	page := readSpecPage(t)
	m := regexp.MustCompile("\\| `DiscoveryRequest\\.search_filters` \\| ([0-9]+) \\|").FindSubmatch(page)
	if m == nil {
		t.Fatal("no DiscoveryRequest.search_filters row in the Field Summary table")
	}
	want, _ := strconv.Atoi(string(m[1]))
	if got := len(loadFilters(t).Properties); got != want {
		t.Errorf("the filter schema has %d keys, the page states %d", got, want)
	}
}

// The protocol SDK's registration-schema compiler, which FORA Server's filter
// vocabulary loader uses, refuses the file today: eleven keys have a pattern outside
// its portable alphabet. The eight label keys use \p{...} classes, and music.language,
// music.release_date_range and music.duration_seconds_range quantify a group whose body
// repeats or branches. This test records that verdict, so a change in either the file
// or the compiler is noticed.
func TestFilterSchemaRegistrationCompilerVerdict(t *testing.T) {
	raw := readFilters(t)
	if _, v := helpers.CompileRegistrationSchema(raw); v != helpers.SchemaUnsafePattern {
		t.Errorf("CompileRegistrationSchema = %s, want %s", v, helpers.SchemaUnsafePattern)
	}
	var doc struct {
		Properties map[string]struct {
			Pattern string `json:"pattern"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var unsafe []string
	for k, p := range doc.Properties {
		if p.Pattern != "" && !helpers.IsSafeSchemaPattern(p.Pattern) {
			unsafe = append(unsafe, k)
		}
	}
	slices.Sort(unsafe)
	want := []string{
		"music.duration_seconds_range", "music.genre", "music.instruments", "music.key",
		"music.language", "music.mood", "music.release_date_range", "music.subgenres",
		"music.suitable_for", "music.themes", "music.version",
	}
	if !slices.Equal(unsafe, want) {
		t.Errorf("keys outside the portable pattern alphabet:\n got %v\nwant %v", unsafe, want)
	}
}

type filterCase struct {
	Name    string          `json:"name"`
	Filters json.RawMessage `json:"filters"`
	At      string          `json:"at"`
}

// The shared vectors: each valid case passes, each invalid case fails at the value it
// breaks, and every key has at least one case of each kind, so no key goes untested.
func TestFilterSchemaVectors(t *testing.T) {
	var cases struct {
		Valid   []filterCase `json:"valid"`
		Invalid []filterCase `json:"invalid"`
	}
	if err := vectorio.Load("testdata/search-filter-cases.json", &cases); err != nil {
		t.Fatal(err)
	}
	sch := compileFilters(t)
	for _, c := range cases.Valid {
		t.Run("valid/"+c.Name, func(t *testing.T) {
			if err := validate(t, sch, string(c.Filters)); err != nil {
				t.Errorf("invalid:\n%v", err)
			}
		})
	}
	for _, c := range cases.Invalid {
		t.Run("invalid/"+c.Name, func(t *testing.T) { checkRefusedCase(t, sch, c) })
	}
	valid, invalid := filterKeysOf(t, cases.Valid), filterKeysOf(t, cases.Invalid)
	for k := range loadFilters(t).Properties {
		if !valid[k] || !invalid[k] {
			t.Errorf("%s needs a valid and an invalid case", k)
		}
	}
}

// checkRefusedCase holds an invalid case to where it breaks: at the value c.At names,
// or, with none, as a key the vocabulary does not list.
func checkRefusedCase(t *testing.T, sch *jsonschema.Schema, c filterCase) {
	t.Helper()
	verr := requireInvalid(t, sch, string(c.Filters))
	switch {
	case c.At == "" && !refusesAKey(verr):
		t.Errorf("not refused as an unlisted key:\n%v", verr)
	case c.At != "" && !locatedAt(verr, c.At):
		t.Errorf("no error at %q:\n%v", c.At, verr)
	}
}

// refusesAKey reports whether e or one of its causes refuses a key that
// additionalProperties does not allow.
func refusesAKey(e *jsonschema.ValidationError) bool {
	if _, ok := e.ErrorKind.(*kind.AdditionalProperties); ok {
		return true
	}
	return slices.ContainsFunc(e.Causes, refusesAKey)
}

// filterKeysOf is the set of filter keys the cases use.
func filterKeysOf(t *testing.T, cases []filterCase) map[string]bool {
	t.Helper()
	keys := map[string]bool{}
	for _, c := range cases {
		var m map[string]json.RawMessage
		decodeInto(t, c.Filters, &m)
		for k := range m {
			keys[k] = true
		}
	}
	return keys
}
