package resolvers_test

// The resolver the entitlement key resolver tests read a stack.Issuer through. It sits
// in a file that declares no test (ADR-003 rule 5).

import (
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness/stack"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// entitlementResolver is the resolver a test reads the issuer through, trusting the
// run's test CA, with its clock now and its diagnostics in logs, or dropped when logs
// is nil.
func entitlementResolver(o *stack.Issuer, now func() time.Time, logs *harness.Logs) *resolvers.EntitlementKeyResolver {
	return resolvers.NewEntitlementKeyResolver(resolvers.EntitlementKeyResolverOptions{
		WBAKeyResolverOptions: resolvers.WBAKeyResolverOptions{RootCAs: o.Trust, Now: now, Logger: logs.Logger()},
	})
}
