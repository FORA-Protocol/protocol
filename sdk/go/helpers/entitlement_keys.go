package helpers

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"
)

// CheckReason names why the profile 1.1 entitlement helpers refused a token, a
// delegation or an input. Each value is a stable token: a refusal error carries
// it as RefusalError.Reason, and a verdict (DelegationResult,
// EntitlementOutcome) in its Reason field. DelegationResult.Denial maps a
// purchase's failure to the wire. The tokens are the Go SDK's own until the shared
// entitlement corpus records them, when they enter sdk/parity/reasons.json: the
// Python and TypeScript SDKs have no entitlement helpers yet.
type CheckReason string

// The reasons the entitlement helpers report. The first group refuses a whole
// delegation, the second one entitlement, the third an input to mint or pack,
// and the fourth a site's entitlement_endpoint.
const (
	ReasonDelegationTooLarge    CheckReason = "delegation_too_large"
	ReasonNoDelegation          CheckReason = "no_delegation"
	ReasonNoPresentation        CheckReason = "no_presentation"
	ReasonLinksUnsupported      CheckReason = "links_unsupported"
	ReasonMalformedPresentation CheckReason = "malformed_presentation"
	ReasonTooManyEntitlements   CheckReason = "too_many_entitlements"
	ReasonDuplicateEntitlement  CheckReason = "duplicate_entitlement"
	ReasonAudienceMismatch      CheckReason = "audience_mismatch"
	ReasonAgentMismatch         CheckReason = "agent_mismatch"

	ReasonMalformedEntitlement CheckReason = "malformed_entitlement"
	ReasonIssuerNotListed      CheckReason = "issuer_not_listed"
	ReasonIssuerBlocked        CheckReason = "issuer_blocked"
	ReasonOverLifetimeCap      CheckReason = "over_lifetime_cap"
	ReasonUnknownKey           CheckReason = "unknown_key"
	ReasonRevokedKey           CheckReason = "revoked_key"
	ReasonKeyOutsideWindow     CheckReason = "key_outside_window"
	ReasonDirectoryUnavailable CheckReason = "directory_unavailable"
	ReasonBadSignature         CheckReason = "bad_signature"
	ReasonExpired              CheckReason = "expired"
	ReasonNotYetValid          CheckReason = "not_yet_valid"
	ReasonHolderMismatch       CheckReason = "holder_mismatch"
	ReasonOutsidePeriod        CheckReason = "outside_period"

	ReasonInvalidInput   CheckReason = "invalid_input"
	ReasonOutlivesPeriod CheckReason = "outlives_period"
	ReasonOutlivesKey    CheckReason = "outlives_key"

	ReasonNoEntitlementEndpoint CheckReason = "no_entitlement_endpoint"
)

// refuseCheck is the refusal of an entitlement helper: a RefusalError with the
// reason token and a short detail. A %w verb in format keeps the cause in the
// error chain.
func refuseCheck(r CheckReason, format string, args ...any) error {
	return refusedFor(r, fmt.Errorf(format, args...))
}

// VerificationKey is a key a KeySource found: the Ed25519 public key and the
// validity window its directory states. A zero NotBefore or NotAfter is
// unbounded on that side.
type VerificationKey struct {
	Public    ed25519.PublicKey
	NotBefore time.Time
	NotAfter  time.Time
}

// KeySource finds the key whose RFC 7638 thumbprint is kid in host's directory:
// an entitlement key directory for an entitlement's iss, a WBA directory for an
// agent or a Broker. One Host is one directory, however the value it was parsed from was spelled.
// It checks the key against the directory's current revocation list on every
// call, so a verification that reuses it never outlives a revocation. It returns
// the key with the validity window its directory states and does not judge it: the
// helpers judge the window once, at the check's Now.
//
// Its errors are classified with errors.Is: ErrUnknownKey for a kid the
// directory does not list, ErrKeyRevoked, ErrKeyOutsideWindow for a key whose
// directory states no window it can read, and any other error as a directory or
// revocation list that cannot be read, a discovery failure for that host only.
type KeySource interface {
	Key(ctx context.Context, host Host, kid string) (VerificationKey, error)
}

var (
	// ErrKeyRevoked reports a key that its directory's revocation list names.
	ErrKeyRevoked = errors.New("helpers: key revoked")
	// ErrKeyOutsideWindow reports a key used outside its not_before and not_after.
	ErrKeyOutsideWindow = errors.New("helpers: key outside its validity window")
)

// keyReason classifies a KeySource error.
func keyReason(err error) CheckReason {
	switch {
	case errors.Is(err, ErrUnknownKey):
		return ReasonUnknownKey
	case errors.Is(err, ErrKeyRevoked):
		return ReasonRevokedKey
	case errors.Is(err, ErrKeyOutsideWindow):
		return ReasonKeyOutsideWindow
	default:
		return ReasonDirectoryUnavailable
	}
}

// lookupKey asks source for kid in host's directory, and checks that the key is
// inside its window at now: the one place the window of a key a KeySource found is
// judged.
func lookupKey(ctx context.Context, source KeySource, host Host, kid string, now time.Time) (VerificationKey, error) {
	if source == nil || host.IsZero() {
		return VerificationKey{}, refuseCheck(ReasonDirectoryUnavailable, "no key source for %q", host)
	}
	k, err := source.Key(ctx, host, kid)
	if err != nil {
		return VerificationKey{}, refuseCheck(keyReason(err), "%s kid %s: %w", host, kid, err)
	}
	if (!k.NotBefore.IsZero() && now.Before(k.NotBefore)) || (!k.NotAfter.IsZero() && !now.Before(k.NotAfter)) {
		return VerificationKey{}, refuseCheck(ReasonKeyOutsideWindow, "%s kid %s", host, kid)
	}
	return k, nil
}
