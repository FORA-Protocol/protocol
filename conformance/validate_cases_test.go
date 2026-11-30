package conformance

import "slices"

// allValidationCases is every constraint probe, the set TestCELRuleCoverage holds
// against the custom CEL ids the proto declares.
func allValidationCases() []validationCase {
	return slices.Concat(licensingCases(), idempotencyCases(), errorDetailCases())
}
