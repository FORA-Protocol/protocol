package resolvers_test

// Go replay of the directory-key-read corpus (directory-key-read-vectors.json), through the
// public resolvers, one subtest per row named by its pointer.

import "testing"

func TestDirectoryKeyReadCorpusReplay(t *testing.T) {
	t.Parallel()
	replayFaceRows(t, "directory-key-read", "directory-key-read-vectors.json", resolveFromDirectoryBody)
}
