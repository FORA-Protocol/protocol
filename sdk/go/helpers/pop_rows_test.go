package helpers_test

// The rows of the corpora that are bare JSON arrays, the proof-of-possession rows first.

import (
	"path/filepath"
	"testing"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

type popVector = vectorio.PopRow

func loadPopVectors(t *testing.T) []popVector {
	t.Helper()
	return readCorpusRows[popVector](t, vectorio.PopFile)
}

// readCorpusRows returns the rows of the corpus file testdata/<file>, a bare JSON array
// of R, and fails t when the file cannot be read or holds no row.
func readCorpusRows[R any](t *testing.T, file string) []R {
	t.Helper()
	var rows []R
	if err := vectorio.Load(filepath.Join("testdata", file), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		t.Fatalf("%s has no rows", file)
	}
	return rows
}

// validPopVector returns the vector the shipped signer produced with a nonce.
func validPopVector(t *testing.T) popVector {
	t.Helper()
	for _, v := range loadPopVectors(t) {
		if v.Name == "valid" {
			return v
		}
	}
	t.Fatal("no valid pop vector found")
	return popVector{}
}
