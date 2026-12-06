package core_test

// Structural guard for the sdk/go L2 low-tier packages after the core/connect
// split. Two invariants are pinned here:
//
//  1. L1 COMPOSITION — the L2 client sign face, the offer Verifier, and the server
//     verify seam compose the sdk/go/helpers L1 primitives (SignRequest,
//     VerifyOffer, VerifyMultisigRequestResolved) rather than re-hand-rolling RFC
//     9421 sign/verify. If a future edit reintroduces the disease — a bespoke
//     sign/verify in L2 — a required marker disappears and the guard fails.
//
//  2. TRANSPORT NEUTRALITY — no non-test .go file of a package core is built from
//     (core itself, the L1 helpers it builds on, the internal packages they call
//     and the generated wire types) may import connectrpc.com/*. That is the Core
//     Invariant of the split: a grpc-go / plain net/http / any-transport consumer
//     of core compiles ZERO Connect. Connect lives ONLY in the bindings
//     sdk/go/connect (client) and sdk/go/connectserver (server). The scan follows
//     imports through other packages (internal/importclosure), so a Connect import
//     core would reach only through another package fails here too.
//
// SCOPE — deliberately the sdk/go L2/L1 packages ONLY. The guard reads this SDK's
// own packages; code in other repositories is outside it.
//
// The behavioral guards (client sign→verify round-trip, fail-closed
// {verified,rejected}, replay rejection, and the compile guard that
// TestExecuteAcceptsOnlyAVerifiedOffer in sdk/go/connect builds) remain the
// primary safety net; this file adds source-level composition and neutrality
// guards beside them.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/guardscan"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/importclosure"
)

// assertComposes fails when the file at path lacks the L1 primitive it must compose.
func assertComposes(t *testing.T, path, marker string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	for _, v := range (guardscan.Site{File: path, Required: []string{marker}}).Violations(string(b)) {
		t.Error(v)
	}
}

// TestLibraryAdoptionGuard_ClientSignComposesL1 pins that the client sign face
// signs via helpers.SignRequest (the L1 primitive) rather than a bespoke RFC
// 9421 signer.
func TestLibraryAdoptionGuard_ClientSignComposesL1(t *testing.T) {
	assertComposes(t, "transport.go", "helpers.SignRequest")
}

// TestLibraryAdoptionGuard_OfferVerifyComposesL1 pins that the unified offer
// Verifier verifies via helpers.VerifyOffer rather than a bespoke check.
func TestLibraryAdoptionGuard_OfferVerifyComposesL1(t *testing.T) {
	assertComposes(t, "verifier.go", "helpers.VerifyOffer")
}

// TestLibraryAdoptionGuard_ServerVerifyComposesL1 pins that the server verify
// seam runs the L1 request verifier rather than a bespoke RFC 9421 verify.
func TestLibraryAdoptionGuard_ServerVerifyComposesL1(t *testing.T) {
	assertComposes(t, "../connectserver/verify.go", "helpers.VerifyMultisigRequestResolved")
}

// TestCoreConnectrpcFree pins that no non-test .go file of a package core is built
// from imports connectrpc.com/* — the transport-neutral L2 substance, and everything
// under it, imposes no Connect dependency. The L1 helpers are among those packages, so
// this pins their neutrality from the guard that owns the core/connect boundary too;
// the helpers package also guards itself (connectrpc_free_test.go).
func TestCoreConnectrpcFree(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	module, err := importclosure.ModulePath(root)
	if err != nil {
		t.Fatal(err)
	}
	closure, err := importclosure.Walk(root, module, module+"/sdk/go/core")
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range []string{"sdk/go/core", "sdk/go/helpers"} {
		if _, ok := closure[module+"/"+pkg]; !ok {
			t.Fatalf("the closure of sdk/go/core no longer reaches %s, so the guard would not scan it", pkg)
		}
	}
	found, scanned, err := importclosure.ImportsUnder(root, closure, "connectrpc.com")
	if err != nil {
		t.Fatal(err)
	}
	for name, path := range found {
		t.Errorf(
			"%s imports %q; core and every package it is built from must be transport-neutral (zero Connect) so a "+
				"non-Connect consumer compiles no connectrpc — the Connect binding lives ONLY in sdk/go/connect",
			name, path)
	}
	if scanned == 0 {
		t.Fatal("scanned 0 non-test .go files for sdk/go/core; the guard is not looking at the right packages")
	}
	if _, statErr := os.Stat("verifier.go"); statErr != nil {
		t.Fatalf("expected sdk/go/core/verifier.go to exist as the guard's anchor: %v", statErr)
	}
}
