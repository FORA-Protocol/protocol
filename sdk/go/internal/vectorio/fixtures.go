package vectorio

import (
	"errors"
	"fmt"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/gen/go/fora/v1/forav1connect"
)

// The Exchange the SDK tests address: its host and its origin.
const (
	ExchangeHost = "exchange.example"
	ExchangeURL  = "https://" + ExchangeHost
)

// CorpusExchangeHost is another Exchange: the one the offer-verify, wire-canonical
// and multisig-chain corpora record, which their emitters keep writing.
const CorpusExchangeHost = "exchange.example.com"

// The published Ed25519 test keys, as hex seeds: RFC 8037 Appendix A and RFC 9421
// Appendix B.1.4.
const (
	RFC8037SeedHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	RFC9421SeedHex = "9f8362f87a484a954e6e740c5b4c0e84229139a20aa8ab56ff66586f6a7d29c5"
)

// DocExample is one of the authentication page's example requests, posted to
// DocTarget: the hex seed of the key that signs it, the origin it names as its
// Signature-Agent, its nonce, its signature window and its body.
type DocExample struct {
	SeedHex, Origin, Nonce string
	Created, Expires       int64
	Body                   string
}

// DocAgentHost is the host of the agent in the page's single-hop example.
const DocAgentHost = "research.example"

// DocDirectoryBody is the page's Key Directory example: the directory of the agent in
// the single-hop example, which lists the RFC 8037 test key.
const DocDirectoryBody = `{
  "keys": [
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "use": "sig",
      "alg": "EdDSA",
      "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
      "not_before": "2026-07-01T00:00:00Z",
      "not_after": "2027-01-01T00:00:00Z"
    }
  ],
  "revocation_url": "https://` + DocAgentHost + `/.well-known/fora-invalidations.json"
}`

// DocTarget is the URL both documented examples are posted to.
const DocTarget = ExchangeURL + forav1connect.ExchangeServiceDiscoverResourcesProcedure

// docQuery is the query both documented examples send, without its closing brace.
const docQuery = `{"ver":"1.0","exchange":"` + ExchangeHost + `",` +
	`"requester":{"id":"research-bot-42","domain":"` + DocAgentHost + `","type":"REQUESTER_TYPE_AGENT"},` +
	`"uris":["https://publisher.example/premium/ai-funding-roundup"]`

// The page's single-hop example, signed by the agent with the RFC 8037 key, and its
// Broker example, the same query with a deadline, signed by the Broker with the RFC
// 9421 key.
var (
	DocSingleHop = DocExample{
		SeedHex: RFC8037SeedHex, Origin: "https://" + DocAgentHost,
		Nonce:   "TsrHAzO3DzKC9fj7sOvG6npFB86tAdaQ1XH4pBDIAPmZ93MbjGmCgXXhEyx-lC4CG6yY3ZwTqAVPC6LEeNMXIg",
		Created: 1790812800, Expires: 1790813100,
		Body: docQuery + `}`,
	}
	DocBroker = DocExample{
		SeedHex: RFC9421SeedHex, Origin: "https://broker.example",
		Nonce:   "7jwqQ5Qo8ytp-rXrRXvOS6tktBBVNJ1Rds5Ypdvh2L3QwG_335-eo89DX7NoxoLuwpT-4uz2aEaIZEzqlKbNIg",
		Created: 1790812801, Expires: 1790813101,
		Body: docQuery + `,"deadline":"0.4s"}`,
	}
)

// TransactionRequest is the request the acceptance tests of more than one package
// build: requester r, idempotency key key, and one item per offer, in order. A nil
// offer is an item that carries no offer.
func TransactionRequest(r *forav1.Requester, key string, offers ...*forav1.Offer) *forav1.TransactionRequest {
	req := &forav1.TransactionRequest{Requester: r, IdempotencyKey: key}
	for _, o := range offers {
		req.Items = append(req.Items, &forav1.TransactionItem{Offer: o})
	}
	return req
}

// ReasonProjection names the typed reason a detail carries the way the error-detail
// corpora record it: field is the name of the ErrorDetail `reason` oneof member that is
// set, and enum is the name of reason, the value helpers.Reason read out of that member.
// Both are "" when reason is nil. The member name is read off the descriptor, so a
// reason family added to the contract is projected under its own name.
func ReasonProjection(detail *forav1.ErrorDetail, reason any) (field, enum string, err error) {
	if reason == nil {
		return "", "", nil
	}
	named, ok := reason.(fmt.Stringer)
	if !ok {
		return "", "", fmt.Errorf("typed reason %T does not name itself", reason)
	}
	m := detail.ProtoReflect()
	od := m.Descriptor().Oneofs().ByName("reason")
	if od == nil {
		return "", "", errors.New("ErrorDetail has no `reason` oneof")
	}
	fd := m.WhichOneof(od)
	if fd == nil {
		return "", "", errors.New("the `reason` oneof is unset on a detail that named a reason")
	}
	return string(fd.Name()), named.String(), nil
}
