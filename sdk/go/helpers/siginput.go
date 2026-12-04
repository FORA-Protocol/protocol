package helpers

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/dunglas/httpsfv"
)

// --- Signature-Input / Signature structured-field parsing (RFC 9421 / RFC 8941) ---
//
// Parsing is delegated to dunglas/httpsfv (the RFC 8941 structured-field
// library) rather than hand-rolled: httpsfv.UnmarshalDictionary tokenizes the
// Signature-Input and Signature dictionaries, so quoting, inner-list, integer,
// and byte-sequence edge cases are the library's contract, not this package's.
// The signature BASE construction stays hand-built (sigbase.go) — it is the
// cross-language byte contract (reference-implementation ADR-020 §8), a distinct concern from parsing.

// parseAllSignatures extracts ALL signature labels from the Signature-Input and
// Signature headers, returning one sigParams per label (in header order) and a
// label→signature-bytes map. Handles 1 or N signatures uniformly; a single-sig
// request is just the N=1 case.
func parseAllSignatures(h http.Header) ([]sigParams, map[string][]byte, error) {
	inputValues := h.Values("Signature-Input")
	if len(inputValues) == 0 {
		return nil, nil, ErrMissingSignatureInput
	}
	sigValues := h.Values("Signature")
	if len(sigValues) == 0 {
		return nil, nil, ErrMissingSignature
	}
	inputDict, err := httpsfv.UnmarshalDictionary(inputValues)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: Signature-Input: %w", ErrMalformedSignatureInput, err)
	}
	sigDict, err := httpsfv.UnmarshalDictionary(sigValues)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: Signature: %w", ErrMalformedSignatureInput, err)
	}
	names := inputDict.Names()
	if len(names) == 0 {
		return nil, nil, fmt.Errorf("%w: no labels found", ErrMalformedSignatureInput)
	}
	rawInner := rawInnerByLabel(inputValues)
	allParams := make([]sigParams, 0, len(names))
	sigMap := make(map[string][]byte, len(names))
	for _, label := range names {
		params, perr := parseInputLabel(inputDict, label)
		if perr != nil {
			return nil, nil, perr
		}
		params.RawInner = rawInner[label]
		allParams = append(allParams, params)
		sigBytes, serr := parseSigLabel(sigDict, label)
		if serr != nil {
			return nil, nil, serr
		}
		sigMap[label] = sigBytes
	}
	return allParams, sigMap, nil
}

// rawInnerByLabel extracts the VERBATIM member value (everything after
// "label=") for each dictionary member across the Signature-Input header
// values, so the verifier can rebuild the signature base with the exact inner
// list the signer emitted (RFC 9421 §2.5). Splitting is quoted-string-aware
// (a keyid may legally contain ',' or parens inside its quotes) and later
// occurrences of a label overwrite earlier ones, matching SFV dictionary
// last-wins semantics so the raw text corresponds to the member httpsfv parsed.
func rawInnerByLabel(values []string) map[string]string {
	out := make(map[string]string)
	for _, v := range values {
		for _, member := range splitTopLevelMembers(v) {
			eq := strings.IndexByte(member, '=')
			if eq <= 0 {
				continue
			}
			label := strings.TrimSpace(member[:eq])
			out[label] = strings.TrimSpace(member[eq+1:])
		}
	}
	return out
}

// splitTopLevelMembers splits one SFV dictionary header value on top-level
// commas, honoring quoted strings and their backslash escapes.
func splitTopLevelMembers(s string) []string {
	var parts []string
	start := 0
	inQuote := false
	escaped := false
	for i := range len(s) {
		switch c := s[i]; {
		case escaped:
			escaped = false
		case c == '\\' && inQuote:
			escaped = true
		case c == '"':
			inQuote = !inQuote
		case c == ',' && !inQuote:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// parseInputLabel converts one Signature-Input dictionary member (an inner list
// of covered components plus the signature params) into a sigParams.
func parseInputLabel(d *httpsfv.Dictionary, label string) (sigParams, error) {
	member, ok := d.Get(label)
	if !ok {
		return sigParams{}, fmt.Errorf("%w: label %q absent", ErrMalformedSignatureInput, label)
	}
	list, ok := member.(httpsfv.InnerList)
	if !ok {
		return sigParams{}, fmt.Errorf("%w: label %q is not an inner list", ErrMalformedSignatureInput, label)
	}
	covered := make([]CoveredComponent, 0, len(list.Items))
	for _, item := range list.Items {
		comp, cerr := coveredFromItem(item)
		if cerr != nil {
			return sigParams{}, cerr
		}
		covered = append(covered, comp)
	}
	params := sigParams{Label: label, Covered: covered}
	if err := applySignatureParams(&params, list.Params); err != nil {
		return sigParams{}, err
	}
	if params.KeyID == "" {
		return sigParams{}, fmt.Errorf("%w: keyid required", ErrMalformedSignatureInput)
	}
	return params, nil
}

// coveredFromItem converts one structured-field item (a covered-component
// identifier such as "@method" or "signature-agent";key="sig1") into a
// CoveredComponent. String-valued component params and Boolean flags are carried:
// key= is the only one a request signature uses, and req the only one a directory
// response signature uses.
func coveredFromItem(item httpsfv.Item) (CoveredComponent, error) {
	name, ok := item.Value.(string)
	if !ok {
		return CoveredComponent{}, fmt.Errorf("%w: component identifier not a string", ErrMalformedSignatureInput)
	}
	comp := CoveredComponent{Name: name}
	if item.Params == nil {
		return comp, nil
	}
	for _, k := range item.Params.Names() {
		v, present := item.Params.Get(k)
		if !present {
			continue
		}
		if v == true {
			comp.Params = append(comp.Params, ComponentParam{Key: k, Flag: true})
			continue
		}
		sv, isStr := v.(string)
		if !isStr {
			return CoveredComponent{}, fmt.Errorf("%w: component param %q not a string", ErrMalformedSignatureInput, k)
		}
		comp.Params = append(comp.Params, ComponentParam{Key: k, Val: sv})
	}
	return comp, nil
}

// applySignatureParams reads the keyid/alg/created/expires/nonce/tag signature
// parameters off the inner list's params into p, and records whether alg was
// present at all.
func applySignatureParams(p *sigParams, params *httpsfv.Params) error {
	if params == nil {
		p.AlgOmitted = true
		return nil
	}
	if err := setStringParam(params, "keyid", &p.KeyID); err != nil {
		return err
	}
	if err := setStringParam(params, "alg", &p.Alg); err != nil {
		return err
	}
	if _, ok := params.Get("alg"); !ok {
		p.AlgOmitted = true
	}
	if err := setIntParam(params, "created", &p.Created); err != nil {
		return err
	}
	if err := setIntParam(params, "expires", &p.Expires); err != nil {
		return err
	}
	if err := setStringParam(params, "nonce", &p.Nonce); err != nil {
		return err
	}
	return setStringParam(params, "tag", &p.Tag)
}

// setStringParam reads the String parameter name into dst when it is present. A
// parameter of another type is malformed.
func setStringParam(params *httpsfv.Params, name string, dst *string) error {
	v, ok := params.Get(name)
	if !ok {
		return nil
	}
	s, isStr := v.(string)
	if !isStr {
		return fmt.Errorf("%w: %s not a string", ErrMalformedSignatureInput, name)
	}
	*dst = s
	return nil
}

// setIntParam reads the Integer parameter name into dst when it is present. A parameter
// of another type is malformed.
func setIntParam(params *httpsfv.Params, name string, dst *int64) error {
	v, ok := params.Get(name)
	if !ok {
		return nil
	}
	n, isInt := v.(int64)
	if !isInt {
		return fmt.Errorf("%w: %s not an integer", ErrMalformedSignatureInput, name)
	}
	*dst = n
	return nil
}

// parseSigLabel extracts the raw signature bytes for label from the Signature
// dictionary. Each member is an item whose value is a byte sequence ([]byte),
// which httpsfv base64-decodes from the `:…:` wire form.
func parseSigLabel(d *httpsfv.Dictionary, label string) ([]byte, error) {
	member, ok := d.Get(label)
	if !ok {
		return nil, fmt.Errorf("%w: Signature label %q not present", ErrMalformedSignatureInput, label)
	}
	item, ok := member.(httpsfv.Item)
	if !ok {
		return nil, fmt.Errorf("%w: Signature label %q is not an item", ErrMalformedSignatureInput, label)
	}
	raw, ok := item.Value.([]byte)
	if !ok {
		return nil, fmt.Errorf("%w: Signature value not a byte sequence", ErrMalformedSignatureInput)
	}
	return raw, nil
}
