package music_test

// What the profile's test files share. The file declares no test (ADR-003 rule 5).

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/FORA-Protocol/protocol/schemas"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// The profile page is the only copy of music-v1.schema.json: the schema is the
// ```json block of its "JSON Schema" section. These tests read it from there, so the
// published schema is the one that is checked.
const specPage = "../../../../website/src/content/docs/protocol/ext-music.mdx"

var schemaFenceRe = regexp.MustCompile("(?s)\n## JSON Schema\n.*?```json[ \t]*\n(.*?)```")

func readSpecPage(t *testing.T) []byte {
	t.Helper()
	page, err := os.ReadFile(specPage)
	if err != nil {
		t.Fatal(err)
	}
	return page
}

// schemaBlock returns the JSON of the offer schema, as the profile page holds it.
func schemaBlock(t *testing.T) []byte {
	t.Helper()
	m := schemaFenceRe.FindSubmatch(readSpecPage(t))
	if m == nil {
		t.Fatalf("no ```json block under \"## JSON Schema\" in %s", specPage)
	}
	return m[1]
}

// compileAt compiles the schema raw as the resource url, with c.
func compileAt(t *testing.T, c *jsonschema.Compiler, url string, raw []byte) *jsonschema.Schema {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("the schema is not JSON: %v", err)
	}
	if err := c.AddResource(url, doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile(url)
	if err != nil {
		t.Fatalf("not a valid schema: %v", err)
	}
	return sch
}

func validate(t *testing.T, sch *jsonschema.Schema, raw string) error {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return sch.Validate(v)
}

// requireInvalid fails t unless sch refuses raw with a validation error, which it returns.
func requireInvalid(t *testing.T, sch *jsonschema.Schema, raw string) *jsonschema.ValidationError {
	t.Helper()
	err := validate(t, sch, raw)
	if err == nil {
		t.Fatal("valid, want an error")
	}
	var verr *jsonschema.ValidationError
	if !errors.As(err, &verr) {
		t.Fatalf("got %T, want *jsonschema.ValidationError: %v", err, err)
	}
	return verr
}

// locatedAt reports whether e or one of its causes is at the JSON pointer at.
func locatedAt(e *jsonschema.ValidationError, at string) bool {
	if "/"+strings.Join(e.InstanceLocation, "/") == at {
		return true
	}
	return slices.ContainsFunc(e.Causes, func(c *jsonschema.ValidationError) bool { return locatedAt(c, at) })
}

// decodeInto unmarshals raw into v and fails t when it does not decode.
func decodeInto(t *testing.T, raw []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

type roundTripCase struct {
	Name   string          `json:"name"`
	Input  json.RawMessage `json:"input"`
	Output json.RawMessage `json:"output"`
}

// loadCases reads the shared cases. The TS and Python tests read the same file.
func loadCases(t *testing.T) []roundTripCase {
	t.Helper()
	var file struct {
		Cases []roundTripCase `json:"cases"`
	}
	if err := vectorio.Load("testdata/music-cases.json", &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) == 0 {
		t.Fatal("no cases in testdata/music-cases.json")
	}
	return file.Cases
}

func readFilters(t *testing.T) []byte {
	t.Helper()
	raw, err := schemas.FS.ReadFile(schemas.MusicSearchFilters)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
