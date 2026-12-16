package resolvers_test

// Go replay of the directory-signature corpus (directory-signature-vectors.json), through
// the public resolvers, one subtest per row named by its pointer.

import "testing"

func TestDirectorySignatureCorpusReplay(t *testing.T) {
	t.Parallel()
	replayFaceRows(t, "directory-signature", "directory-signature-vectors.json", resolveUnderResponseSignature)
}
