package main

import (
	"fmt"
	"strings"
)

// constEntry pairs a generated identifier with its source token.
type constEntry struct {
	ident string
	token string
}

// constEntriesFor converts tokens to (ident, token) pairs in declaration order
// using identName, erroring if any token does not yield a valid identifier or if
// two tokens map to the same one. Codegen fails loudly rather than emitting a
// broken or silently-shadowed constant. Collision detection is per-language: two
// tokens may collide in one language's identifier scheme but not another's.
func constEntriesFor(tokens []string, identName func(string) (string, error)) ([]constEntry, error) {
	entries := make([]constEntry, 0, len(tokens))
	byIdent := make(map[string]string, len(tokens))
	for _, tok := range tokens {
		id, err := identName(tok)
		if err != nil {
			return nil, err
		}
		if prev, dup := byIdent[id]; dup {
			return nil, fmt.Errorf("tokens %q and %q both map to identifier %q", prev, tok, id)
		}
		byIdent[id] = tok
		entries = append(entries, constEntry{ident: id, token: tok})
	}
	return entries, nil
}

// constEntries builds Go-identifier entries (used by the Go emitter and tests);
// other languages call constEntriesFor with their own identName.
func constEntries(tokens []string) ([]constEntry, error) {
	return constEntriesFor(tokens, constName)
}

// reservedIdents are identifiers the emitted package already defines; a token
// must not map onto one of them.
var reservedIdents = map[string]bool{
	"All":          true,
	"IsRegistered": true,
	"Aliases":      true,
	"Canonical":    true,
}

// constNameSpecial maps tokens that do not yield a valid, non-colliding exported
// identifier to an explicit one.
var constNameSpecial = map[string]string{
	"*":   "Worldwide", // "*" is not a legal Go identifier
	"all": "AllUses",   // bare "All" would shadow the emitted All slice
}

// pyConstNameSpecial / pyReservedIdents are the Python (UPPER_SNAKE) twins of
// constNameSpecial / reservedIdents above. ALL is the emitted tuple; the
// is_registered function is lowercase, so it never collides with an UPPER_SNAKE
// constant and need not be reserved.
var pyConstNameSpecial = map[string]string{
	"*":   "WORLDWIDE",
	"all": "ALL_USES", // bare "ALL" would shadow the emitted ALL tuple
}

var pyReservedIdents = map[string]bool{"ALL": true, "ALIASES": true}

// identScheme is how one naming convention turns a token into an identifier.
type identScheme struct {
	table    string            // the special-case table's name, as an error names it
	special  map[string]string // tokens named explicitly
	reserved map[string]bool
	join     func(parts []string) string // the identifier of a token's words
	valid    func(string) bool
	// validSpecial and validDerived say what valid asks of a special-case entry and
	// of a derived identifier.
	validSpecial, validDerived string
}

// constName converts a vocabulary token to an exported PascalCase Go identifier.
// "accesses" → "Accesses", "units-manufactured" → "UnitsManufactured",
// "sq-km" → "SqKm", "news_publisher" → "NewsPublisher", "*" → "Worldwide".
//
// It returns an error (rather than emitting a broken constant) when a token does
// not yield a valid exported identifier — e.g. a leading digit — or collides
// with one the package reserves; the fix is to add a constNameSpecial mapping.
func constName(token string) (string, error) {
	return identScheme{
		table: "constNameSpecial", special: constNameSpecial, reserved: reservedIdents,
		join: pascalCase, valid: isExportedIdent,
		validSpecial: "exported Go identifier", validDerived: "exported Go identifier",
	}.name(token)
}

// pyConstName converts a vocabulary token to an UPPER_SNAKE_CASE Python constant:
// "accesses" → "ACCESSES", "units-manufactured" → "UNITS_MANUFACTURED",
// "sq-km" → "SQ_KM", "*" → "WORLDWIDE". It errors (rather than emitting broken
// Python) on a token that cannot form a valid constant — e.g. a leading digit —
// or that collides with a reserved name; the fix is a pyConstNameSpecial mapping.
func pyConstName(token string) (string, error) {
	return identScheme{
		table: "pyConstNameSpecial", special: pyConstNameSpecial, reserved: pyReservedIdents,
		join: upperSnakeCase, valid: isUpperSnakeIdent,
		validSpecial: "UPPER_SNAKE identifier", validDerived: "Python constant",
	}.name(token)
}

func (s identScheme) name(token string) (string, error) {
	if id, ok := s.special[token]; ok {
		return s.checkSpecial(token, id)
	}
	id := s.join(strings.FieldsFunc(token, func(r rune) bool {
		return r == '-' || r == '_' || r == '.'
	}))
	if !s.valid(id) {
		return "", fmt.Errorf("token %q does not yield a valid %s (got %q); add a %s mapping",
			token, s.validDerived, id, s.table)
	}
	if s.reserved[id] {
		return "", fmt.Errorf("token %q maps to reserved identifier %q; add a %s mapping", token, id, s.table)
	}
	return id, nil
}

// checkSpecial holds a special-case mapping to the rules a derived identifier
// meets; otherwise a bad entry would emit broken code silently.
func (s identScheme) checkSpecial(token, id string) (string, error) {
	if !s.valid(id) {
		return "", fmt.Errorf("%s[%q] = %q is not a valid %s", s.table, token, id, s.validSpecial)
	}
	if s.reserved[id] {
		return "", fmt.Errorf("%s[%q] = %q collides with a reserved identifier", s.table, token, id)
	}
	return id, nil
}

func pascalCase(parts []string) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(strings.ToUpper(p[:1]))
		b.WriteString(p[1:])
	}
	return b.String()
}

func upperSnakeCase(parts []string) string {
	for i, p := range parts {
		parts[i] = strings.ToUpper(p)
	}
	return strings.Join(parts, "_")
}

// isExportedIdent reports whether s is a legal exported Go identifier over the
// ASCII token alphabet: an uppercase first letter, then letters/digits. The same
// rule applies to the TypeScript const names (TS uses the same PascalCase).
func isExportedIdent(s string) bool {
	return isUpperLed(s, func(c byte) bool { return isASCIIUpper(c) || isASCIIDigit(c) || c >= 'a' && c <= 'z' })
}

// isUpperSnakeIdent reports whether s is a legal UPPER_SNAKE Python identifier
// over the ASCII token alphabet: an uppercase first letter, then uppercase
// letters / digits / underscores.
func isUpperSnakeIdent(s string) bool {
	return isUpperLed(s, func(c byte) bool { return isASCIIUpper(c) || isASCIIDigit(c) || c == '_' })
}

// isUpperLed reports whether s starts with an uppercase ASCII letter and every
// later byte satisfies rest.
func isUpperLed(s string, rest func(byte) bool) bool {
	if s == "" || !isASCIIUpper(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !rest(s[i]) {
			return false
		}
	}
	return true
}

func isASCIIUpper(c byte) bool { return c >= 'A' && c <= 'Z' }

func isASCIIDigit(c byte) bool { return c >= '0' && c <= '9' }
