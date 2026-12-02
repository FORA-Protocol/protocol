// Package requestflows held the DiscoverResources handler example of the
// retired Exchange request-flows page, compiled against typed stubs.
//
// Deprecated: the page and its example are retired, and nothing in this module
// uses the package. It stays, with the exported API it had in v1.2.1, because
// the module promises that a minor release removes no exported package; the
// next major version removes it. DiscoverResources answers every call with
// CodeUnimplemented.
package requestflows

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// ExchangeHandler is the handler the example was a method of.
//
// Deprecated: see the package documentation.
type ExchangeHandler struct{}

// DiscoverResources answers every call with CodeUnimplemented.
//
// Deprecated: see the package documentation.
func (h *ExchangeHandler) DiscoverResources(
	_ context.Context,
	_ *connect.Request[forav1.ResourceQuery],
) (*connect.Response[forav1.ResourceResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("requestflows: the example is retired"))
}

// Billing answers subscription questions for the account the query resolved.
//
// Deprecated: see the package documentation.
type Billing interface {
	CheckSubscription(ctx context.Context, billingRef, tenantID string) (*SubscriptionStatus, error)
	SubscriptionQuota(ctx context.Context, subscriptionID, tenantID string) []*forav1.SubscriptionQuotaInfo
}

// Account is the registered account a key directory resolves to.
//
// Deprecated: see the package documentation.
type Account struct{ BillingRef string }

// TenantConfig is the publisher tenant the queried URIs belong to.
//
// Deprecated: see the package documentation.
type TenantConfig struct{ ID, Identity string }

// SubscriptionRecord is one subscription with the root issuer keys it trusts.
//
// Deprecated: see the package documentation.
type SubscriptionRecord struct {
	ID             string
	TrustedIssuers []helpers.TrustedIssuer
}

// SubscriptionStatus is the billing view of one subscription.
//
// Deprecated: see the package documentation.
type SubscriptionStatus struct {
	Active         bool
	SubscriptionID string
}
