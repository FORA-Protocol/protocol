package corpusrow

import (
	"encoding/json"
	"os"
	"path"
	"testing"
)

// TestEachCorpusIsTheRegistryEntryOfItsID requires the registry, sdk/parity/corpora.json,
// to list each corpus this package names under the id its pointers carry, at its file.
func TestEachCorpusIsTheRegistryEntryOfItsID(t *testing.T) {
	raw, err := os.ReadFile("../../../parity/corpora.json")
	if err != nil {
		t.Fatal(err)
	}
	var registry struct {
		Corpora map[string]struct {
			File string `json:"file"`
		} `json:"corpora"`
	}
	if err := json.Unmarshal(raw, &registry); err != nil {
		t.Fatal(err)
	}
	for id, file := range map[string]string{signedURLID: SignedURLFile, popID: PopFile} {
		entry, ok := registry.Corpora[id]
		if !ok {
			t.Errorf("the registry lists no corpus %q", id)
			continue
		}
		if got := path.Base(entry.File); got != file {
			t.Errorf("the registry lists %q at %s, not %s", id, entry.File, file)
		}
	}
	if got := PopPointer("valid"); got != "pop#valid" {
		t.Errorf("PopPointer = %q, want pop#valid", got)
	}
	if got := SignedURLPointer("expired"); got != "signedurl#expired" {
		t.Errorf("SignedURLPointer = %q, want signedurl#expired", got)
	}
}
