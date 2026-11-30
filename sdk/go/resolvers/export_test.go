package resolvers

// EmitOrCheck is emitOrCheck for the emitters of the external test package, which
// drive faces from more than one package.
var EmitOrCheck = emitOrCheck

// The corpus harness (corpus_harness_test.go), for the external test package.
var (
	ReservedRows = reservedRows
	OutcomeOf    = outcomeOf
	ReservedURL  = reservedURL
	GuardedGet   = guardedGet
)
