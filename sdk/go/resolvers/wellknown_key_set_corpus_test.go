package resolvers_test

// Go replay of the wellknown-key-set corpus (wellknown-key-set-vectors.json), through the
// public WellKnownKeyResolver, one subtest per row named by its pointer.

import "testing"

func TestWellKnownKeySetCorpusReplay(t *testing.T) {
	t.Parallel()
	replayFaceRows(t, "wellknown-key-set", "wellknown-key-set-vectors.json", resolveFromKeySet)
}
