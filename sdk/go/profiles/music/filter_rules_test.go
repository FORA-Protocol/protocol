package music_test

import (
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// Each key filters on a field of the offer schema, and its value rule is derived from
// that field's rule: a label key uses the Label pattern; an identifier key, music.ipi
// and music.language the field's pattern; music.energy and music.parental_warning a
// pattern of the field's enum; music.label and music.publisher the name's minLength;
// the range keys the offer's lower bound for music.bpm and music.duration_seconds, and
// two release dates; the boolean keys the boolean type. A key that takes a list has
// minItems 1 and the same rule on each item. Every key must have a derived rule, so a
// new key fails here until its rule is tied to the offer schema.
func TestFilterSchemaUsesTheOfferSchemaFormats(t *testing.T) {
	offer := loadOfferSchema(t)
	offer.checkRangeBounds()
	want := offer.wantFilterRules()

	var doc struct {
		Properties map[string]map[string]any `json:"properties"`
	}
	decodeInto(t, readFilters(t), &doc)
	// music.publisher and music.ipi filter on keys inside music.publishers and
	// music.contributors; every other key names its field, a range key with _range.
	inside := map[string]bool{"music.publisher": true, "music.ipi": true}
	for key, p := range doc.Properties {
		if field := strings.TrimSuffix(key, "_range"); !offer.defines(field) && !inside[key] {
			t.Errorf("%s filters on %s, which the offer schema does not define", key, field)
		}
		checkFilterRule(t, key, p, want[key])
	}
}

// checkFilterRule compares what the filter key declares, less its annotations, with the
// rule want derived from the offer schema; a nil want is a key with no derived rule.
func checkFilterRule(t *testing.T, key string, declared, want map[string]any) {
	t.Helper()
	if want == nil {
		t.Errorf("%s has no rule derived from the offer schema", key)
		return
	}
	got := map[string]any{}
	for k, v := range declared {
		if k != "description" && k != "examples" {
			got[k] = v
		}
	}
	if !reflect.DeepEqual(got, want) {
		gj, _ := json.Marshal(got)
		wj, _ := json.Marshal(want)
		t.Errorf("%s:\n got %s\nwant %s", key, gj, wj)
	}
}

// offerSchema reads the offer schema's members, failing its test on an absent one.
type offerSchema struct {
	t    *testing.T
	root map[string]any
}

func loadOfferSchema(t *testing.T) offerSchema {
	t.Helper()
	o := offerSchema{t: t}
	decodeInto(t, schemaBlock(t), &o.root)
	return o
}

func (o offerSchema) at(path ...string) map[string]any {
	o.t.Helper()
	node := o.root
	for _, k := range path {
		next, ok := node[k].(map[string]any)
		if !ok {
			o.t.Fatalf("the offer schema has no %s", strings.Join(path, "/"))
		}
		node = next
	}
	return node
}

func (o offerSchema) prop(key string) map[string]any {
	o.t.Helper()
	return o.at("properties", key)
}

func (o offerSchema) defines(key string) bool {
	_, ok := o.at("properties")[key]
	return ok
}

// pattern is the "pattern" of m.
func (o offerSchema) pattern(m map[string]any) string {
	o.t.Helper()
	v, ok := m["pattern"].(string)
	if !ok || v == "" {
		o.t.Fatalf("the offer schema has no \"pattern\" here: %v", m)
	}
	return v
}

// enumPattern is the pattern that admits exactly the values of m's enum.
func (o offerSchema) enumPattern(m map[string]any) string {
	o.t.Helper()
	vals, ok := m["enum"].([]any)
	if !ok || len(vals) == 0 {
		o.t.Fatalf("the offer schema has no enum here: %v", m)
	}
	alts := make([]string, len(vals))
	for i, v := range vals {
		alts[i] = regexp.QuoteMeta(v.(string))
	}
	return "^(?:" + strings.Join(alts, "|") + ")$"
}

// checkRangeBounds holds the bounds the range patterns encode: a bpm is an integer of
// at least 1, and a duration a number above 0.
func (o offerSchema) checkRangeBounds() {
	o.t.Helper()
	if b := o.prop("music.bpm"); b["type"] != "integer" || b["minimum"] != 1.0 {
		o.t.Errorf("offer music.bpm is %v; music.bpm_range encodes an integer of at least 1", b)
	}
	if d := o.prop("music.duration_seconds"); d["type"] != "number" || d["exclusiveMinimum"] != 0.0 {
		o.t.Errorf("offer music.duration_seconds is %v; music.duration_seconds_range encodes a number above 0", d)
	}
}

// listRule is the rule of a key that takes a value or a list of them: constraint, a
// "pattern" or a "minLength", holds the value and each item. A nil value constrains none.
func listRule(constraint string, value any) map[string]any {
	item := map[string]any{"type": "string"}
	out := map[string]any{"type": []any{"string", "array"}, "minItems": 1.0}
	if value != nil {
		item[constraint], out[constraint] = value, value
	}
	out["items"] = item
	return out
}

// wantFilterRules is the rule of every filter key, derived from the offer schema.
func (o offerSchema) wantFilterRules() map[string]map[string]any {
	o.t.Helper()
	want := o.listRules()
	for key, rule := range o.rangeAndBooleanRules() {
		want[key] = rule
	}
	return want
}

// listRules are the rules of the keys that take a value or a list.
func (o offerSchema) listRules() map[string]map[string]any {
	o.t.Helper()
	pat := func(p string) map[string]any { return listRule("pattern", p) }
	want := map[string]map[string]any{
		"music.ipi":   pat(o.pattern(o.at("$defs", "IPI"))),
		"music.label": listRule("minLength", o.prop("music.label")["minLength"]),
		"music.publisher": listRule(
			"minLength", o.at("$defs", "Publisher", "properties", "name")["minLength"],
		),
	}
	for _, k := range []string{"music.isrc", "music.upc", "music.grid", "music.iswc", "music.language"} {
		want[k] = pat(o.pattern(o.prop(k)))
	}
	for _, k := range []string{"music.energy", "music.parental_warning"} {
		want[k] = pat(o.enumPattern(o.prop(k)))
	}
	label := o.pattern(o.at("$defs", "Label"))
	for _, k := range []string{
		"music.genre", "music.subgenres", "music.themes", "music.mood", "music.instruments",
		"music.suitable_for", "music.key", "music.version",
	} {
		want[k] = pat(label)
	}
	return want
}

// rangeAndBooleanRules are the rules of the range keys and the boolean keys.
func (o offerSchema) rangeAndBooleanRules() map[string]map[string]any {
	o.t.Helper()
	const posInt = "[0-9]*[1-9][0-9]*"
	const posNum = `(?:[0-9]*[1-9][0-9]*(?:\.[0-9]+)?|[0-9]+\.[0-9]*[1-9][0-9]*)`
	rangeOf := func(n string) map[string]any {
		return map[string]any{"type": "string", "pattern": "^(?:" + n + "-" + n + "|" + n + "-|-" + n + ")$"}
	}
	date := o.pattern(o.prop("music.release_date"))
	date = date[1 : len(date)-1]
	return map[string]map[string]any{
		"music.bpm_range":              rangeOf(posInt),
		"music.duration_seconds_range": rangeOf(posNum),
		"music.release_date_range": {
			"type":    "string",
			"pattern": "^(?:" + date + "/" + date + "|" + date + "/|/" + date + ")$",
		},
		"music.vocals":      {"type": o.prop("music.vocals")["type"]},
		"music.contains_ai": {"type": o.prop("music.contains_ai")["type"]},
	}
}
