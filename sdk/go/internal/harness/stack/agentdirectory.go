package stack

import (
	"crypto/ed25519"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
)

// The Web Bot Auth key directory a peer serves for a signer: the directory a signature
// that names the peer's origin as its Signature-Agent resolves its key in.

// AgentDirectory starts an Origin, "agent" of the cast unless opts name another, that
// serves the fixture agent's Web Bot Auth key directory (DirectoryOf), so a signature
// that names the origin as its Signature-Agent resolves to the agent's key. Python's
// Agent.directory_on and TypeScript's Agent.directoryOn are its counterparts.
func AgentDirectory(tb testing.TB, opts ...harness.Option) *Origin {
	tb.Helper()
	return DirectoryOf(tb, []ed25519.PublicKey{harness.TheAgent(tb).Keys.Public},
		append([]harness.Option{harness.Named("agent")}, opts...)...)
}

// DirectoryOf starts an Origin that serves a Web Bot Auth key directory listing keys, in
// order, each valid from five minutes before the wall clock for helpers.DefaultKeyValidity
// (helpers.DirectoryDocument), and counts each fetch (Origin.DirectoryHits).
func DirectoryOf(tb testing.TB, keys []ed25519.PublicKey, opts ...harness.Option) *Origin {
	tb.Helper()
	o := NewOrigin(tb, opts...)
	o.Directory(helpers.DirectoryDocument(keys, 0, harness.Wall()))
	return o
}
