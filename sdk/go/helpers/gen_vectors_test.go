package helpers

// Golden-vector emitter for the cross-language parity corpus (reference-implementation ADR-020 §8).
//
// DETERMINISM: every key is derived from a FIXED hardcoded Ed25519 seed and
// every created/expires/now is a FIXED unix timestamp — never time.Now() or a
// random source — so re-running the emitter reproduces byte-identical files
// (drift-gated in CI alongside the generated artifacts).
//
// `go test` compares the committed vectors with a fresh emit, and a mismatch leaves
// a .got file beside each stale corpus for scripts/vectors.sh to move into place. Living in
// package helpers (internal test) lets the emitter reuse the unexported
// signature-base machinery (buildSignatureBase / sigParams / plainComponents /
// signatureInputInner) so the PoP vectors carry the exact bytes the edge
// verifier reconstructs.
