package helpers

import (
	"slices"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// hostAnchoredVector is one HostAnchored case: whether a value a remote document
// supplied may be dialled, given the host that served that document.
type hostAnchoredVector struct {
	Name      string `json:"name"`
	Anchor    string `json:"anchor"`
	Candidate string `json:"candidate"`
	Anchored  bool   `json:"anchored"`
	Outcome   string `json:"outcome"`
}

type hostAnchoredCase struct {
	name      string
	anchor    string
	candidate string
	want      bool
	wantErr   bool
}

// buildHostAnchoredVectors enumerates the anchor rule. Three families have to
// CROSS here rather than sit beside each other, because each crossing is where an
// independent port diverges while passing every single-family case:
//
//   - scheme borrowing × port. A side that named no scheme borrows the other's,
//     so which port counts as default is decided per pair, not per value. A port
//     that assumes https for a schemeless anchor un-anchors every plaintext
//     directory that spelled :80 in full.
//   - default-port folding × scheme. http://x and https://x both reduce to no
//     port, but x:443 does NOT equal http://x:80 — the folding is what keeps the
//     port rule from quietly becoming a scheme check, and reversing that reading
//     turns two different services into one.
//   - label boundary × port. The hostname and the port are compared as two
//     values; joined into one string, a legitimate subdomain on a port would be
//     refused for having the port.
func buildHostAnchoredVectors(t *testing.T) []hostAnchoredVector {
	t.Helper()
	cases := slices.Concat(
		nameAnchoredCases(),
		portAnchoredCases(),
		addressAnchoredCases(),
		referenceReadingAnchoredCases(),
	)
	out := make([]hostAnchoredVector, 0, len(cases))
	for _, c := range cases {
		anchored, err := HostAnchored(c.anchor, c.candidate)
		if (err != nil) != c.wantErr {
			t.Fatalf("host_anchored vector %s: oracle error=%v, intended error=%v", c.name, err, c.wantErr)
		}
		if anchored != c.want {
			t.Fatalf("host_anchored vector %s: oracle verdict=%v, intended=%v", c.name, anchored, c.want)
		}
		out = append(out, hostAnchoredVector{
			Name:      c.name,
			Anchor:    c.anchor,
			Candidate: c.candidate,
			Anchored:  anchored,
			Outcome:   vectorio.OutcomeOf(t, "host-rule.host_anchored#"+c.name, err, RefusalReason),
		})
	}
	return out
}

// nameAnchoredCases compare names.
func nameAnchoredCases() []hostAnchoredCase {
	return []hostAnchoredCase{
		// The ordinary shapes.
		{"same_host", "exchange.example", "https://exchange.example/v1", true, false},
		{"subdomain", "exchange.example", "https://api.exchange.example/v1", true, false},
		{"both_bare", "exchange.example", "exchange.example", true, false},
		{"unrelated_host", "exchange.example", "https://cdn.other.example/v1", false, false},

		// A parent is not anchored to its own child: the rule admits a set that
		// grows downward, never upward.
		{"parent_is_not_anchored_to_child", "api.exchange.example", "https://exchange.example/v1", false, false},

		// The mistake an attacker registers a domain to exploit.
		{"label_boundary_trick", "a.com", "https://evil-a.com/v1", false, false},
		{"suffix_without_a_label_boundary", "a.com", "https://xa.com/v1", false, false},

		// Spelling, not identity.
		{"case_is_folded", "Exchange.Example", "https://EXCHANGE.example/v1", true, false},
		{"trailing_root_dot_on_the_anchor", "exchange.example.", "https://exchange.example/v1", true, false},
		{"trailing_root_dot_on_the_candidate", "exchange.example", "https://exchange.example./v1", true, false},

		// ONE trailing dot is trimmed, not every trailing dot. Python's rstrip
		// removes them all, which would make a doubled root dot compare equal to a
		// name that never carried one.
		{"doubled_root_dot_is_not_the_same_name", "exchange.example..", "https://exchange.example/v1", false, false},
		{"doubled_root_dot_on_both_sides", "exchange.example..", "https://exchange.example../v1", true, false},
	}
}

// portAnchoredCases cross the default port with scheme borrowing and the label
// boundary.
func portAnchoredCases() []hostAnchoredCase {
	return []hostAnchoredCase{
		// Default port folding. Writing :443 out is not a refusal.
		{
			"default_port_written_out_on_the_candidate",
			"exchange.example",
			"https://exchange.example:443/v1",
			true,
			false,
		},
		{"default_port_written_out_on_the_anchor", "exchange.example:443", "https://exchange.example/v1", true, false},
		{"scheme_is_not_compared", "http://x.example", "https://x.example", true, false},
		{"each_scheme_folds_its_own_default", "http://x.example:80", "https://x.example:443", true, false},

		// Scheme borrowing. The anchors in this SDK arrive schemeless, so which
		// port is the default is the other side's scheme, not an assumed https.
		{"schemeless_anchor_borrows_plaintext", "a.example:80", "http://a.example:80/rev", true, false},
		{"schemeless_anchor_does_not_assume_https", "a.example:80", "https://a.example/v1", false, false},
		{"borrowing_decides_the_default_not_equality", "x.example:443", "http://x.example:80/v1", false, false},
		{"default_of_the_other_scheme_is_not_folded", "https://x.example:80", "http://x.example:80", false, false},

		// Port × label boundary.
		{"different_port", "exchange.example:8443", "https://exchange.example:9443/v1", false, false},
		{"subdomain_on_the_same_port", "exchange.example:8443", "https://api.exchange.example:8443/v1", true, false},
		{"subdomain_on_another_port", "exchange.example", "https://api.exchange.example:8443/v1", false, false},

		// Case × non-default port: neither family alone catches a port that folds
		// case only in the portless branch.
		{
			"case_folded_with_a_non_default_port",
			"Exchange.Example:8443",
			"https://EXCHANGE.example:8443/v1",
			true,
			false,
		},

		// An unknown scheme has no default to fold, so its port is kept verbatim.
		{"unknown_scheme_keeps_its_port", "x.example:443", "ftp://x.example:443/v1", true, false},
	}
}

// addressAnchoredCases are userinfo, IPv6 literals and unreadable sides.
func addressAnchoredCases() []hostAnchoredCase {
	return []hostAnchoredCase{
		// Userinfo is IGNORED here, deliberately. Anchoring answers "is this the
		// same party", and a credential is a separate refusal with a separate
		// reason — the endpoint rule makes it, over this same reading.
		{"candidate_userinfo_is_ignored", "exchange.example", "https://user:pass@exchange.example/v1", true, false},
		{"schemeless_candidate_userinfo_is_ignored", "exchange.example", "user:pass@exchange.example", true, false},

		// IPv6 literals compare with their brackets stripped.
		{"ipv6_same_host_and_port", "[::1]:8443", "https://[::1]:8443/v1", true, false},
		{"ipv6_default_port_folds", "[::1]", "https://[::1]:443/v1", true, false},
		{"ipv6_v4_mapped_same_host", "[::ffff:127.0.0.1]", "https://[::ffff:127.0.0.1]/v1", true, false},
		// A bracket payload that is not an IPv6 address cannot be read, on either
		// side. The other side names the same host without the brackets, so the
		// bracket is the one fault: read past it, the pair is anchored.
		{"ipv6_anchor_is_not_an_address", "[not-an-ip]", "https://not-an-ip/v1", false, true},
		{"ipv6_candidate_is_not_an_address", "not-an-ip", "https://[not-an-ip]/v1", false, true},
		{"ipv6_candidate_is_ipv4_bracketed", "127.0.0.1", "https://[127.0.0.1]/v1", false, true},

		// Neither side can be unreadable.
		{"empty_anchor", "", "https://exchange.example", false, true},
		{"empty_candidate", "exchange.example", "", false, true},
		{"candidate_has_no_authority", "exchange.example", "/v1", false, true},
		{"candidate_control_character", "exchange.example", "https://exchange.example\n/v1", false, true},
		{"anchor_control_character", "exchange.example\n", "https://exchange.example", false, true},
	}
}

// referenceReadingAnchoredCases are the reference reading, at the surface a caller
// reaches for.
func referenceReadingAnchoredCases() []hostAnchoredCase {
	return []hostAnchoredCase{
		// The candidate half of the three fixes, at the surface a caller reaches for.
		// Each answered TRUE in a port before it read the reference the way the
		// oracle does — the first while the fetch would have gone somewhere else
		// entirely.
		{
			"candidate_backslash_in_userinfo",
			"exchange.example",
			"http://evil.example\\@exchange.example/rev",
			false,
			true,
		},
		// The one fault is the "://" in a path segment. Read as a schemeless value or
		// past the separator, the host is exchange.example either way, so neither
		// reading leaves the pair unanchored.
		{"candidate_separator_in_a_path_segment", "exchange.example", "exchange.example/x://exchange.example", false, true},
		{"candidate_scheme_starting_with_a_digit", "exchange.example", "1https://exchange.example/", false, true},
		{"candidate_doubled_colon_after_the_scheme", "exchange.example", "http:://exchange.example/", false, true},
		{"candidate_escape_in_query", "exchange.example", "https://exchange.example/v1?q=a%20b", true, false},
		{"candidate_escape_in_path", "exchange.example", "https://exchange.example/p%41th", true, false},
		{"candidate_malformed_escape_in_path", "exchange.example", "https://exchange.example/p%zzth", false, true},
		{"candidate_at_sign_in_the_path", "exchange.example", "https://exchange.example/v1@x", true, false},
		{"candidate_malformed_escape_in_fragment", "exchange.example", "https://exchange.example/#%zz", false, true},
		{"candidate_query_inside_a_fragment", "exchange.example", "https://exchange.example/#a?b=%zz", false, true},
		{"candidate_escape_in_fragment", "exchange.example", "https://exchange.example/#%25", true, false},
	}
}
