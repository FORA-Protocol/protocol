package stack

import (
	"context"
	"errors"
)

// AlgorithmSigner is a signer that names a key id and an algorithm and holds no key,
// for a test of a refusal of a signer whose algorithm the code under test does not
// accept. The refusal comes before a signature is asked for, so Sign fails.
type AlgorithmSigner struct {
	// ID is the key id the signer reports.
	ID string
	// Alg is the algorithm the signer reports.
	Alg string
}

// KeyID returns the key id.
func (s AlgorithmSigner) KeyID() string { return s.ID }

// Algorithm returns the algorithm.
func (s AlgorithmSigner) Algorithm() string { return s.Alg }

// Sign always fails: a test that reaches it did not refuse the algorithm first.
func (AlgorithmSigner) Sign(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("stack: AlgorithmSigner must not be asked to sign")
}
