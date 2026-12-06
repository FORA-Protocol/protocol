package stack

import (
	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// ValidQuery is a discovery query that passes the proto rules, which every SDK client
// and server checks: it names the cast's Exchange and one URI, and carries the fixture
// agent as its requester.
func ValidQuery() *forav1.ResourceQuery {
	return ValidQueryFor("https://publisher.test/a")
}

// ValidQueryFor is ValidQuery asking about uris.
func ValidQueryFor(uris ...string) *forav1.ResourceQuery {
	return &forav1.ResourceQuery{Exchange: vectorio.ExchangeHost, Uris: uris, Requester: harness.Requester()}
}
