package helpers

// The host and the bodies of the authentication page's documented examples, written
// once. The emitters in this package sign them into the corpora, and the tests in
// package helpers_test reproduce the page from them through export_test.go.

// docAuthority is the host the documented agent signs as and serves its key
// directory from.
const docAuthority = "research.acme.example"

// docQuery is the request body the single-hop and Broker examples share, without
// its closing brace.
const docQuery = `{"ver":"1.0","exchange":"exchange.example","requester":{"id":"research-bot-42",` +
	`"domain":"` + docAuthority + `","type":"REQUESTER_TYPE_AGENT"},` +
	`"uris":["https://publisher.example/premium/ai-funding-roundup"]`

// docSingleHopBody is the single-hop example's body: the query, closed.
const docSingleHopBody = docQuery + "}"

// docBrokerBody is the Broker example's body: the query with the Broker's deadline.
const docBrokerBody = docQuery + `,"deadline":"0.4s"}`

// docBody is the documented agent's key directory, as the page shows it.
const docBody = "{\n  \"keys\": [\n    {\n      \"kty\": \"OKP\",\n      \"crv\": \"Ed25519\",\n" +
	"      \"use\": \"sig\",\n      \"alg\": \"EdDSA\",\n" +
	"      \"x\": \"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\n" +
	"      \"not_before\": \"2026-07-01T00:00:00Z\",\n      \"not_after\": \"2027-01-01T00:00:00Z\"\n" +
	"    }\n  ],\n" +
	"  \"revocation_url\": \"https://" + docAuthority + "/.well-known/fora-invalidations.json\"\n}"
