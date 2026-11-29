package helpers

import (
	"context"
	"encoding/hex"
	"net/http"
	"testing"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// vectorRequest decodes the body of the vector called name and builds its request,
// with no header set.
func vectorRequest(t *testing.T, name, method, url, bodyHex string) (*http.Request, []byte) {
	t.Helper()
	body, err := hex.DecodeString(bodyHex)
	if err != nil {
		t.Fatalf("%s: decode body: %v", name, err)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, url, nil)
	if err != nil {
		t.Fatalf("%s: new request: %v", name, err)
	}
	return req, body
}

// transactionRequestOf builds the transaction request a request-acceptance vector
// describes: its requester, its idempotency key and one item per offer.
func transactionRequestOf(
	id, domain, idempotencyKey string, items []requestAcceptanceVectorItem,
) *forav1.TransactionRequest {
	offers := make([]*forav1.Offer, 0, len(items))
	for _, item := range items {
		offers = append(offers, &forav1.Offer{Signature: item.OfferSig, Exchange: item.Exchange})
	}
	return vectorio.TransactionRequest(&forav1.Requester{Id: id, Domain: domain}, idempotencyKey, offers...)
}
