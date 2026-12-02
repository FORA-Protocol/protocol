// Package conformance — lookup_test.go checks the bare-name → message resolution behind
// contract.go's UnmarshalContractMessage, and holds walkOnce, the descriptor walk
// json_name_inverse_test.go and licenseterm_crossfield_coverage_test.go share.
//
// The corpus (Case.Message) and the {/* fora-validate: X */} doc markers carry
// BARE message names — the same names the generated Pydantic/Zod classes use —
// so resolution tries each contract package in order. Bare names are unique
// across the packages; contract.go's AssertUniqueBareNames proves it (see
// TestContractBareNamesUnique) and corpusgen re-checks it at generation time.
package conformance

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
)

// walkOnce calls visit on root and on every message the walk reaches, once each: visit
// returns the messages the walk continues from.
func walkOnce(
	root protoreflect.MessageDescriptor,
	visit func(protoreflect.MessageDescriptor) []protoreflect.MessageDescriptor,
) {
	seen := map[protoreflect.FullName]bool{}
	pending := []protoreflect.MessageDescriptor{root}
	for len(pending) > 0 {
		md := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[md.FullName()] {
			continue
		}
		seen[md.FullName()] = true
		pending = append(pending, visit(md)...)
	}
}

// TestContractBareNamesUnique exercises the guard corpusgen relies on, inside the test
// binary too — so a cross-package name collision fails `go test ./...`, not only the
// next `go run ./conformance/corpusgen`.
func TestContractBareNamesUnique(t *testing.T) {
	if err := AssertUniqueBareNames(); err != nil {
		t.Fatal(err)
	}
	if len(Contract) == 0 {
		t.Fatal("no contract files — the guard would be vacuous")
	}
}

// TestUnmarshalContractMessageNamesAnUnknownMessage tells the two ways a decode fails
// apart: a bare name no contract package defines wraps ErrUnknownContractMessage, and a
// body that does not parse as a message that exists does not.
func TestUnmarshalContractMessageNamesAnUnknownMessage(t *testing.T) {
	if _, err := UnmarshalContractMessage("NoSuchMessage", []byte(`{}`)); !errors.Is(err, ErrUnknownContractMessage) {
		t.Errorf("an unknown name: err = %v, want ErrUnknownContractMessage", err)
	}
	_, err := UnmarshalContractMessage("ErrorDetail", []byte(`{"no_such_field": 1}`))
	if err == nil || errors.Is(err, ErrUnknownContractMessage) {
		t.Errorf("a body that does not parse: err = %v, want a parse error", err)
	}
	if m, err := UnmarshalContractMessage("ErrorDetail", []byte(`{}`)); err != nil || m == nil {
		t.Errorf("a known name and a body that parses: %v, %v", m, err)
	}
}
