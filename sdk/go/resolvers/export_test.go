package resolvers

// The corpus harness (corpus_harness_test.go) and the peer that answers a content read
// (answering_peer_test.go), for the external test package.
var (
	ReservedRowsForTest  = reservedRows
	ReservedURLForTest   = reservedURL
	GuardedGetForTest    = guardedGet
	AnsweringPeerForTest = answeringPeer
)

// The shared GET of the document reads, for the document-fetch corpus, whose key_directory
// and document rows drive it below the public readers (document_fetch_rows_test.go).
var (
	FetchDocumentForTest           = fetchDocument
	FetchDocumentNoRedirectForTest = fetchDocumentNoRedirect
	GuardedClientForTest           = guardedClient
)
