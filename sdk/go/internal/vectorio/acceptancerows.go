package vectorio

import forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"

// OfferAcceptanceRow is a row of acceptance-vectors.json. A refused row names in Empty the
// requester field it leaves empty; an accepted row carries no Empty.
// Outcome is "accepted", or "refused:" and the token the SDK reports for the empty requester.
type OfferAcceptanceRow struct {
	Name            string `json:"name"`
	Outcome         string `json:"outcome"`
	Empty           string `json:"empty,omitempty"`
	OfferSig        string `json:"offer_sig"`
	RequesterID     string `json:"requester_id"`
	RequesterDomain string `json:"requester_domain"`
	IdempotencyKey  string `json:"idempotency_key"`
	CanonicalJCS    string `json:"canonical_jcs"`
	SignatureHex    string `json:"signature_hex"`
	PubkeyB64       string `json:"pubkey_b64"`
	SeedHex         string `json:"seed_hex"`
}

// OfferInput is the offer and the requester the row describes.
func (r OfferAcceptanceRow) OfferInput() (*forav1.Offer, *forav1.Requester) {
	return &forav1.Offer{Signature: r.OfferSig}, &forav1.Requester{Id: r.RequesterID, Domain: r.RequesterDomain}
}

// RequestAcceptanceItem is one item of a RequestAcceptanceRow.
type RequestAcceptanceItem struct {
	OfferSig string `json:"offer_sig"`
	Exchange string `json:"exchange"`
}

// RequestAcceptanceRow is a row of request-acceptance-vectors.json. A refused row names in
// Empty the requester field it leaves empty; an accepted row carries no Empty.
// Outcome is "accepted", or "refused:" and the token the SDK reports for the empty requester.
type RequestAcceptanceRow struct {
	Name            string                  `json:"name"`
	Outcome         string                  `json:"outcome"`
	Empty           string                  `json:"empty,omitempty"`
	Items           []RequestAcceptanceItem `json:"items"`
	RequesterID     string                  `json:"requester_id"`
	RequesterDomain string                  `json:"requester_domain"`
	IdempotencyKey  string                  `json:"idempotency_key"`
	CanonicalJCS    string                  `json:"canonical_jcs"`
	SignatureHex    string                  `json:"signature_hex"`
	PubkeyB64       string                  `json:"pubkey_b64"`
	SeedHex         string                  `json:"seed_hex"`
}

// RequestInput is the transaction request the row describes: its requester, its
// idempotency key and one item per row item, in order.
func (r RequestAcceptanceRow) RequestInput() *forav1.TransactionRequest {
	offers := make([]*forav1.Offer, 0, len(r.Items))
	for _, it := range r.Items {
		offers = append(offers, &forav1.Offer{Signature: it.OfferSig, Exchange: it.Exchange})
	}
	requester := &forav1.Requester{Id: r.RequesterID, Domain: r.RequesterDomain}
	return TransactionRequest(requester, r.IdempotencyKey, offers...)
}

// Payload is the request-acceptance payload the row describes, built field by field
// with no check, so a refused row's payload keeps its empty requester field.
func (r RequestAcceptanceRow) Payload() *forav1.AgentRequestAcceptancePayload {
	p := &forav1.AgentRequestAcceptancePayload{
		RequesterId: r.RequesterID, RequesterDomain: r.RequesterDomain, IdempotencyKey: r.IdempotencyKey,
	}
	for _, it := range r.Items {
		p.Items = append(p.Items, &forav1.AgentRequestAcceptanceItem{OfferSig: it.OfferSig, Exchange: it.Exchange})
	}
	return p
}
