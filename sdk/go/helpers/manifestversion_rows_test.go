package helpers

// The row of the manifest-version corpus, which its emitter writes and its replay reads.

// manifestVersionVector is one CheckWellKnownManifestVersion case: the ver the
// manifest carried (meaningless when Present is false), whether the member was
// present at all, and the outcome: "accepted", or "refused:" and the reason token. The
// corpus carries no reason string on purpose — the three languages phrase their errors in their own
// vocabularies.
type manifestVersionVector struct {
	Name    string `json:"name"`
	Ver     string `json:"ver"`
	Present bool   `json:"present"`
	Outcome string `json:"outcome"`
}
