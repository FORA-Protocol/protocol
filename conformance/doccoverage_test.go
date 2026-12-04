// Package conformance — doccoverage_test.go holds the doc-completeness guard.
//
// The existing doc-conformance gate (scripts/check-doc-conformance.sh) is a
// denylist: it catches a REMOVED or RENAMED identifier that lingers in the docs.
// It is structurally blind to the opposite failure — a type, field, RPC, or enum
// that was ADDED to the contract but never documented. That omission class is
// exactly what slipped through review (a whole service and a response field
// absent from the reference page while every guard stayed green).
//
// This test closes it: it walks the descriptor and asserts the reference page
// (reference/proto-fora.mdx) documents every service+method, every top-level
// message and its fields, and every enum. Scope is the descriptor, so a newly
// added symbol is in scope the instant it exists. The only hand-maintained
// surface is docCoverageExempt, which the test proves is necessary on every run.
package conformance

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
)

// The (descriptor file, reference page) pairs come from contract.go's Contract —
// the same list every other descriptor-walking guard iterates. Every pair is walked;
// the docCoverageExempt self-clean runs ONCE after all pages so a shared exemption is
// not misflagged as stale.

// docCoverageExempt lists "Type" or "Type.field" symbols that are intentionally
// not documented on the reference page, each with a reason. The test proves each
// entry is still real (the type/field exists) and still needed (it is in fact
// absent from its section) — self-cleaning in both directions.
var docCoverageExempt = map[string]string{}

// headingRe matches a markdown section heading and captures its text.
var headingRe = regexp.MustCompile(`(?m)^#{2,6}\s+(.+?)\s*$`)

// refSections splits the reference page into sections keyed by their heading
// text, each section's body running until the next heading of equal-or-higher
// level. Fenced code blocks are stripped first so a `#` inside a fence is never
// mistaken for a heading.
func refSections(t *testing.T, path string) (sections map[string]string, whole string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading reference page %s: %v (wrong working directory?)", path, err)
	}
	whole = string(b)
	// Strip fenced code blocks for heading detection.
	noFence := regexp.MustCompile("(?s)```.*?```").ReplaceAllString(whole, "")
	idx := headingRe.FindAllStringSubmatchIndex(noFence, -1)
	sections = map[string]string{}
	for i, m := range idx {
		name := strings.TrimSpace(noFence[m[2]:m[3]])
		bodyStart := m[1]
		bodyEnd := len(noFence)
		if i+1 < len(idx) {
			bodyEnd = idx[i+1][0]
		}
		sections[name] = noFence[bodyStart:bodyEnd]
	}
	if len(sections) == 0 {
		t.Fatalf("no headings parsed from %s — format drifted; this guard would be vacuous.", path)
	}
	return
}

// backticked reports whether `tok` appears wrapped in backticks anywhere in body
// (the table-cell form the reference page uses for field/RPC names).
func backticked(body, tok string) bool {
	return strings.Contains(body, "`"+tok+"`")
}

// directiveRe matches a `::proto-message|service|enum{name=X}` directive. It renders X (and ALL
// its members) straight from the descriptor — coverage by construction — so a generated type
// needs no per-member check.
var directiveRe = regexp.MustCompile(`::proto-(?:message|service|enum)\{name=([A-Za-z0-9]+)`)

// refCoverage checks one reference page against the contract file it documents. The exemptions it
// used and the symbols it found missing are shared by every page of a run.
type refCoverage struct {
	page      ContractFile
	sections  map[string]string
	generated map[string]bool
	used      map[string]bool
	missing   *[]string
}

// exempt reports whether key is in docCoverageExempt, and records that the exemption was needed.
func (c refCoverage) exempt(key string) bool {
	if _, ok := docCoverageExempt[key]; ok {
		c.used[key] = true
		return true
	}
	return false
}

func (c refCoverage) flag(msg string) { *c.missing = append(*c.missing, msg) }

// covered reports whether the type needs no section check: it is generated, or exempt. A type
// with neither a directive nor a heading is flagged, and not covered.
func (c refCoverage) covered(kind, directive, name string) bool {
	if c.generated[name] || c.exempt(name) {
		return true
	}
	if _, ok := c.sections[name]; !ok {
		c.flag(kind + " " + name + " is neither generated (::" + directive + ") nor a `### " + name +
			"` section on " + c.page.RefPage)
		return true
	}
	return false
}

// checkServices requires every RPC of every service to be named in its section.
func (c refCoverage) checkServices(svcs protoreflect.ServiceDescriptors) {
	for i := 0; i < svcs.Len(); i++ {
		svc := svcs.Get(i)
		name := string(svc.Name())
		if c.covered("service", "proto-service", name) {
			continue
		}
		ms := svc.Methods()
		for j := 0; j < ms.Len(); j++ {
			m := string(ms.Get(j).Name())
			key := name + "." + m
			if !backticked(c.sections[name], m) && !c.exempt(key) {
				c.flag("RPC " + key + " is not listed in the `### " + name + "` section")
			}
		}
	}
}

// checkMessages requires every field of every top-level message to be named in its section.
func (c refCoverage) checkMessages(msgs protoreflect.MessageDescriptors) {
	for i := 0; i < msgs.Len(); i++ {
		md := msgs.Get(i)
		name := string(md.Name())
		if c.covered("message", "proto-message", name) {
			continue
		}
		fs := md.Fields()
		for j := 0; j < fs.Len(); j++ {
			fname := string(fs.Get(j).Name())
			key := name + "." + fname
			if !backticked(c.sections[name], fname) && !c.exempt(key) {
				c.flag("field " + key + " is missing from the `### " + name + "` field table")
			}
		}
	}
}

// checkEnums requires every enum to be generated (::proto-enum) or to have a `### EnumName` heading.
func (c refCoverage) checkEnums(enums protoreflect.EnumDescriptors) {
	for i := 0; i < enums.Len(); i++ {
		c.covered("enum", "proto-enum", string(enums.Get(i).Name()))
	}
}

func TestReferencePageCoversContract(t *testing.T) {
	used := map[string]bool{}
	var missing []string

	totalSvcs, totalMsgs, totalEnums := 0, 0, 0
	for _, page := range Contract {
		sections, whole := refSections(t, page.RefPage)
		generated := map[string]bool{}
		for _, m := range directiveRe.FindAllStringSubmatch(whole, -1) {
			generated[m[1]] = true
		}
		c := refCoverage{page: page, sections: sections, generated: generated, used: used, missing: &missing}

		f := page.File
		c.checkServices(f.Services())
		c.checkMessages(f.Messages())
		c.checkEnums(f.Enums())
		totalSvcs += f.Services().Len()
		totalMsgs += f.Messages().Len()
		totalEnums += f.Enums().Len()
	}

	// ── Self-cleaning exemptions (ONCE, after every page) ────────────────────
	for key, reason := range docCoverageExempt {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("docCoverageExempt[%q] has an empty reason; every exemption must say why.", key)
		}
		if !used[key] {
			t.Errorf("docCoverageExempt[%q] is stale: the symbol is documented (or no longer exists) — remove it.", key)
		}
	}

	sort.Strings(missing)
	t.Logf("checked reference coverage for %d services, %d top-level messages, %d enums across %d pages",
		totalSvcs, totalMsgs, totalEnums, len(Contract))
	for _, m := range missing {
		t.Error("undocumented: " + m)
	}
}

// guard against an unused import if the descriptor handle changes shape.
var _ protoreflect.FileDescriptor = Contract[0].File
