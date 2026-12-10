package helpers

// The WG-01 Signature-Agent cases the corpus emitter signs and records: what a
// verifier accepts, the members it ignores, and the values it refuses. Each case
// states the refusal its author intends; the emitter takes the outcome from the
// REAL Go verifier and refuses to write a case where the two disagree.

import "github.com/FORA-Protocol/protocol/sdk/go/internal/wbadir"

// wbaMember is the one-member dictionary sig1="<v>".
func wbaMember(v string) string { return `sig1="` + v + `"` }

// The members the cases share: the signer's well-known URL, and another signer's
// member a request may carry beside it.
var (
	wbaWellKnownMember = wbaMember(wbaWellKnown)
	wbaOtherMember     = `other="` + wbadir.URL("https://other.example") + `"`
)

// wbaCases is every verifier case, in corpus order.
func wbaCases() []wbaCase {
	return append(append(wbaAcceptedCases(), wbaIgnoredCases()...), wbaRefusedCases()...)
}

func wbaAcceptedCases() []wbaCase {
	return []wbaCase{
		// Accepted: each names the well-known key directory of agent.example (or of
		// relay.example:8443), whichever form carries it.
		{name: "well_known_url", lines: []string{wbaWellKnownMember}, sdk: wbaWellKnown},
		{name: "bare_origin_completed", lines: []string{wbaMember(negAgent)}, edit: noEdit},
		{
			name:  "well_known_url_with_port",
			lines: []string{wbaMember(wbadir.URL("https://relay.example:8443"))},
			sdk:   wbadir.URL("https://relay.example:8443"),
		},
		{
			name:  "bare_origin_with_port_completed",
			lines: []string{wbaMember("https://relay.example:8443")},
			edit:  noEdit,
		},
		{name: "legacy_string_well_known_url", lines: []string{`"` + wbaWellKnown + `"`}, edit: legacyCovered},
		{name: "legacy_string_bare_origin_completed", lines: []string{`"` + negAgent + `"`}, edit: legacyCovered},
		{
			name:  "member_key_differs_from_label",
			lines: []string{`agent="` + wbaWellKnown + `"`},
			edit: func(p *sigParams) {
				p.Covered = append(plainComponents(requiredCoveredComponents...), signatureAgentComponent("agent"))
			},
		},
		{
			name:  "repeated_field_lines_member_on_first",
			lines: []string{wbaWellKnownMember, wbaOtherMember},
			edit:  noEdit,
		},
		{
			name:  "repeated_field_lines_member_on_second",
			lines: []string{wbaOtherMember, wbaWellKnownMember},
			edit:  noEdit,
		},
		{name: "escaped_quote_in_another_member", lines: []string{`x="a\"b", ` + wbaWellKnownMember}, edit: noEdit},
		{
			name:  "ignored_member_beside_the_signers",
			lines: []string{wbaOtherMember + `;type=directory, ` + wbaWellKnownMember},
			edit:  noEdit,
		},
	}
}

func wbaIgnoredCases() []wbaCase {
	return []wbaCase{
		// A member that carries any parameter is ignored, and the signature covering
		// it names no directory.
		{
			name:    "member_with_parameter",
			lines:   []string{wbaWellKnownMember + `;type=directory`},
			edit:    noEdit,
			refusal: wbadir.ReasonIgnored,
		},
		{
			name:    "member_type_directory_string",
			lines:   []string{wbaMember(negAgent) + `;type="directory"`},
			edit:    noEdit,
			refusal: wbadir.ReasonIgnored,
		},
		{
			name: "member_type_directory_token", lines: []string{wbaMember(negAgent) + `;type=directory`}, edit: noEdit,
			refusal: wbadir.ReasonIgnored,
		},
		{
			name:    "member_with_other_parameter",
			lines:   []string{wbaWellKnownMember + `;x=1`},
			edit:    noEdit,
			refusal: wbadir.ReasonIgnored,
		},
		{
			name:    "member_type_other",
			lines:   []string{wbaWellKnownMember + `;type="jwks"`},
			edit:    noEdit,
			refusal: wbadir.ReasonIgnored,
		},
		// A dependency row, which ADR-002 rule 9 allows: WG-01 §5.2.1 has a verifier ignore
		// a member that carries a parameter, so the member's value is never read, and one
		// that is not a String and also carries a parameter is ignored, not refused for
		// its form.
		{
			name:    "member_not_a_string_with_parameter",
			lines:   []string{`sig1=agent;x=1`},
			edit:    noEdit,
			refusal: wbadir.ReasonIgnored,
		},
		{
			name:    "legacy_string_with_parameter",
			lines:   []string{`"` + wbaWellKnown + `";type=directory`},
			edit:    legacyCovered,
			refusal: wbadir.ReasonIgnored,
		},
		{
			name:    "repeated_field_lines_member_with_parameter",
			lines:   []string{wbaOtherMember, wbaWellKnownMember + `;type=directory`},
			edit:    noEdit,
			refusal: wbadir.ReasonIgnored,
		},
	}
}

func wbaRefusedCases() []wbaCase {
	return []wbaCase{
		// Any other URL is refused with a typed reason.
		{
			name:    "other_path",
			lines:   []string{wbaMember(negAgent + "/jwks.json")},
			edit:    noEdit,
			refusal: wbadir.ReasonNotKeyDirectory,
		},
		{
			name:    "origin_with_trailing_slash",
			lines:   []string{wbaMember(negAgent + "/")},
			edit:    noEdit,
			refusal: wbadir.ReasonNotKeyDirectory,
		},
		{
			name: "well_known_path_with_trailing_slash", lines: []string{wbaMember(wbaWellKnown + "/")}, edit: noEdit,
			refusal: wbadir.ReasonNotKeyDirectory,
		},
		{
			name:    "well_known_path_in_another_case",
			lines:   []string{wbaMember(negAgent + "/.well-known/HTTP-Message-Signatures-Directory")},
			edit:    noEdit,
			refusal: wbadir.ReasonNotKeyDirectory,
		},
		{
			name:    "query",
			lines:   []string{wbaMember(wbaWellKnown + "?v=1")},
			edit:    noEdit,
			refusal: wbadir.ReasonNotKeyDirectory,
		},
		{
			name:    "bare_origin_with_query",
			lines:   []string{wbaMember(negAgent + "?v=1")},
			edit:    noEdit,
			refusal: wbadir.ReasonNotKeyDirectory,
		},
		{
			name:    "fragment",
			lines:   []string{wbaMember(wbaWellKnown + "#k")},
			edit:    noEdit,
			refusal: wbadir.ReasonNotKeyDirectory,
		},
		{
			name: "escaped_quote_in_the_covered_value", lines: []string{`sig1="` + wbaWellKnown + `\"x"`}, edit: noEdit,
			refusal: wbadir.ReasonNotKeyDirectory,
		},
		{
			name: "http_well_known_url", lines: []string{wbaMember(wbadir.URL("http://agent.example"))}, edit: noEdit,
			refusal: wbadir.ReasonNotOrigin,
		},
		{
			name:    "http_bare_origin",
			lines:   []string{wbaMember("http://agent.example")},
			edit:    noEdit,
			refusal: wbadir.ReasonNotOrigin,
		},
		{
			name: "bare_origin_with_trailing_dot", lines: []string{wbaMember(negAgent + ".")}, edit: noEdit,
			refusal: wbadir.ReasonNotOrigin,
		},
		{
			name: "well_known_url_with_trailing_dot", lines: []string{wbaMember(wbadir.URL(negAgent + "."))}, edit: noEdit,
			refusal: wbadir.ReasonNotOrigin,
		},
		{
			name: "credentials", lines: []string{wbaMember(wbadir.URL("https://user@agent.example"))}, edit: noEdit,
			refusal: wbadir.ReasonNotOrigin,
		},
		{
			name: "uppercase_host", lines: []string{wbaMember(wbadir.URL("https://Agent.example"))}, edit: noEdit,
			refusal: wbadir.ReasonNotOrigin,
		},
		{name: "member_not_a_string", lines: []string{`sig1=agent`}, edit: noEdit, refusal: wbadir.ReasonForm},
	}
}
