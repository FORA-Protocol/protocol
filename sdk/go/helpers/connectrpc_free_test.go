package helpers_test

// Structural neutrality guard for the sdk/go L1 helpers package (the
// core/connect split with the folded-in AsConnectError decouple). The Core
// Invariant of that split is transport neutrality: a grpc-go / plain
// net/http / any-transport consumer that only wants the neutral L1 mechanics
// (ErrorDetail builders, sign/verify, key-resolution, money, signed URLs) must
// compile ZERO Connect. The Connect-coupled pieces (AsConnectError, the
// connect.Error unwrap in ErrorDetailFrom) live in the connect binding.
//
// This is a STRUCTURAL guard, not a behavior test: the byte-level behavior net
// lives in the L2 suites (sdk/go/core/*, sdk/go/connect/*). This guard pins the
// package-boundary invariant those suites cannot see.
//
// SCOPE — every package of this module that helpers is built from, helpers
// included (helpersClosure, in source_fixture_test.go). A scan of this directory
// alone could not see a Connect import pulled in through another package, such
// as an internal package helpers calls; the closure follows imports through
// them. The generated wire packages under gen/ are scanned too: the check reads
// import specs, so their comments cannot trip it, and a generated Connect stub
// entering the closure would.
//
// Import detection reads real import specs (importclosure.ImportUnder), NOT a raw
// substring match, so a doc comment that merely mentions "connectrpc.com" (e.g.
// validate.go's prose about connectrpc.com/validate) is correctly NOT flagged —
// only an actual import counts.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/importclosure"
)

// TestHelpersConnectrpcFree pins the neutrality invariant: no non-test .go file of
// a package helpers is built from may import connectrpc.com/*.
func TestHelpersConnectrpcFree(t *testing.T) {
	root, _, closure := helpersClosure(t)
	found, scanned, err := importclosure.ImportsUnder(root, closure, "connectrpc.com")
	if err != nil {
		t.Fatal(err)
	}
	for name, path := range found {
		t.Errorf(
			"%s imports %q; every package the L1 helpers are built from must be transport-neutral (zero Connect) so a "+
				"non-Connect consumer compiles no connectrpc — move the Connect-coupled code (AsConnectError / connect.Error "+
				"unwrap) into the connect binding",
			name, path)
	}
	if scanned == 0 {
		t.Fatal("scanned 0 non-test .go files for sdk/go/helpers; the guard is not looking at the right packages")
	}
	// Cross-check the scan is anchored on the real package, not an empty cwd.
	if _, statErr := os.Stat(filepath.Join(".", "errordetail.go")); statErr != nil {
		t.Fatalf("expected sdk/go/helpers/errordetail.go to exist as the guard's anchor: %v", statErr)
	}
}
