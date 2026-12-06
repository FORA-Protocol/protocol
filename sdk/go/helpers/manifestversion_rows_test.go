package helpers

// The row of the manifest-version corpus, which its emitter writes and its replay reads.

// manifestVersionVector is one CheckWellKnownManifestVersion case: the ver the
// manifest carried (meaningless when Present is false), whether the member was
// present at all, and whether the rule accepts the document. Accepted carries no
// reason string on purpose — the three languages phrase their errors in their own
// vocabularies.
type manifestVersionVector struct {
	Name     string `json:"name"`
	Ver      string `json:"ver"`
	Present  bool   `json:"present"`
	Accepted bool   `json:"accepted"`
}
