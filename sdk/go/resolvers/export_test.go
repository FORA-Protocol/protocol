package resolvers

// The corpus harness (corpus_harness_test.go) and the peer that answers a content read
// (answering_peer_test.go), for the external test package.
var (
	ReservedRowsForTest  = reservedRows
	ReservedURLForTest   = reservedURL
	GuardedGetForTest    = guardedGet
	AnsweringPeerForTest = answeringPeer
)
