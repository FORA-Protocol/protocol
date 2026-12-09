package resolvers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// EntitlementKeyDirectoryPath is the fixed path each issuer serves the keys it signs
// entitlements with at, on its own origin: https://{iss} followed by it.
const EntitlementKeyDirectoryPath = "/.well-known/fora-entitlement-keys"

// EntitlementKeyDirectoryMediaType is the media type an entitlement key directory is
// served under. A directory served under any other is a discovery failure for its
// issuer.
const EntitlementKeyDirectoryMediaType = "application/jwk-set+json"

// defaultMaxEntitlementDirectoryBytes is the largest directory body read when the
// caller configures none: about 7,000 Ed25519 keys.
const defaultMaxEntitlementDirectoryBytes = 1 << 20

// privateKeyMembers are the JWK members that carry private key material. A directory
// key that carries one is never valid.
var privateKeyMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// EntitlementKeyResolverOptions tune an EntitlementKeyResolver. The embedded
// WBAKeyResolverOptions apply as they do to a WBAKeyResolver, with an entitlement's
// iss as the host read: the client (nil builds the SDK's SSRF-guarded one, because the
// token is unverified when its iss is read), its RootCAs, the cache TTL, the
// revocation poll, the debounce of the unknown-kid refetch, the clock, the poll timer
// and the logger, which also receives the refusal of every invalid directory key, at
// error level. A client the caller supplies is used as given and is the caller's
// responsibility (AGENTS.md, "SDK code"); the directory and its revocation list are
// still read over https with no redirect. Zero values are safe defaults.
type EntitlementKeyResolverOptions struct {
	WBAKeyResolverOptions
	// MaxDirectoryBytes is the largest directory body the resolver reads (≤0 → 1 MiB).
	// The protocol sets no limit; each verifier configures its own.
	MaxDirectoryBytes int64
}

// EntitlementKeyResolver resolves the keys that verify entitlements: a
// helpers.KeySource over each issuer's entitlement key directory. It is the WBA
// resolver's code with the directory read as an input: the same cache (one hour unless
// TTL says otherwise), the same unknown-kid refetch, the same revocation snapshot and
// poller, and the same fetch rules (https, status 200 only, no redirect, through the
// guarded client unless one is supplied).
//
// The entitlement key directory differs from a WBA directory as the profile states: it
// is served as EntitlementKeyDirectoryMediaType, its response is not signed, it must
// name a revocation_url on its own origin, and every key carries a kid that is its RFC
// 7638 thumbprint, with not_before and not_after. A key that does not, or one that
// carries a private member, is never valid and is logged. A directory without a
// revocation_url, or under another media type, is a discovery failure for its issuer.
type EntitlementKeyResolver struct {
	inner *WBAKeyResolver
}

// NewEntitlementKeyResolver constructs an EntitlementKeyResolver with defaults applied.
func NewEntitlementKeyResolver(o EntitlementKeyResolverOptions) *EntitlementKeyResolver {
	limit := o.MaxDirectoryBytes
	if limit <= 0 {
		limit = defaultMaxEntitlementDirectoryBytes
	}
	// The resolver applies the options' defaults once; the directory read logs to the
	// logger it settled on.
	inner := newKeyDirectoryResolver(o.WBAKeyResolverOptions, nil)
	inner.read = entitlementDirectoryRead(limit, inner.book.logger)
	return &EntitlementKeyResolver{inner: inner}
}

// Key implements helpers.KeySource for the entitlement key directory of iss.
func (r *EntitlementKeyResolver) Key(ctx context.Context, iss helpers.Host, kid string) (
	helpers.VerificationKey, error,
) {
	return r.inner.keyIn(ctx, iss, kid)
}

// Prefetch reads the entitlement key directories of hosts, such as a publisher and its
// listed contributors, and their revocation lists, so a later verification makes no
// fetch. It returns every failure, joined; a host that fails is fetched again on use.
func (r *EntitlementKeyResolver) Prefetch(ctx context.Context, hosts ...helpers.Host) error {
	var errs []error
	for _, h := range hosts {
		if _, err := r.inner.syncRefresh(ctx, "https://"+h.String(), h.String()); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", h, err))
		}
	}
	return errors.Join(errs...)
}

// Run drives the revocation poller until ctx is cancelled, as WBAKeyResolver.Run.
func (r *EntitlementKeyResolver) Run(ctx context.Context) { r.inner.Run(ctx) }

// Key implements helpers.KeySource for the WBA directory of host, the agent and Broker
// keys a presentation and an acceptance are verified with: the directory at
// https://host/.well-known/http-message-signatures-directory, under the same rules as
// Resolve, except that the key's validity window comes back with it for the caller to
// judge.
func (r *WBAKeyResolver) Key(ctx context.Context, host helpers.Host, kid string) (helpers.VerificationKey, error) {
	return r.keyIn(ctx, host, kid)
}

// keyIn resolves kid in the directory of host, read from its https origin, as a
// helpers.KeySource answers: the key with the window its directory states, which the
// caller judges at its own clock (helpers checks it once, at the check's Now). A key
// whose directory states no valid window has none to judge, and is refused as outside
// it.
func (r *WBAKeyResolver) keyIn(ctx context.Context, host helpers.Host, kid string) (helpers.VerificationKey, error) {
	if host.IsZero() || kid == "" {
		return helpers.VerificationKey{}, fmt.Errorf("%w: no host or kid", helpers.ErrUnknownKey)
	}
	jwk, err := r.resolveIn(ctx, "https://"+host.String(), host.String(), kid)
	if err != nil {
		return helpers.VerificationKey{}, err
	}
	pub, err := wbaPublicKey(jwk)
	if err != nil {
		return helpers.VerificationKey{}, fmt.Errorf("%w: %w", helpers.ErrUnknownKey, err)
	}
	notBefore, notAfter, ok := wbaKeyWindow(jwk)
	if !ok {
		return helpers.VerificationKey{}, fmt.Errorf("%w: kid=%q states no valid window", helpers.ErrKeyOutsideWindow, kid)
	}
	return helpers.VerificationKey{Public: pub, NotBefore: notBefore, NotAfter: notAfter}, nil
}

// entitlementDirectoryRead is the EntitlementKeyResolver's directoryRead: the directory
// at base, read with no redirect and up to limit bytes, served as
// EntitlementKeyDirectoryMediaType and naming a revocation_url. Only its valid keys are
// kept; each invalid one is logged at error level.
func entitlementDirectoryRead(limit int64, logger *slog.Logger) directoryRead {
	return func(ctx context.Context, client *http.Client, base string) (*forav1.WBAFile, error) {
		f, err := fetchDocumentNoRedirectUpTo(ctx, client, base+EntitlementKeyDirectoryPath, limit)
		if err != nil {
			return nil, err
		}
		if f.mediaType != EntitlementKeyDirectoryMediaType {
			return nil, fmt.Errorf("%w: %w: %s was served as %q",
				ErrDirectoryUnavailable, ErrMediaTypeRefused, f.url, f.mediaType)
		}
		dir, keys, err := decodeEntitlementDirectory(f)
		if err != nil {
			return nil, err
		}
		out := &forav1.WBAFile{RevocationUrl: proto.String(dir.GetRevocationUrl())}
		for i, raw := range keys {
			k, why := entitlementDirectoryKey(raw)
			if why != "" {
				logger.ErrorContext(ctx, "entitlement key directory lists an invalid key; it is never used",
					"directory", f.url, "key", i, "reason", why)
				continue
			}
			out.Keys = append(out.Keys, k)
		}
		return out, nil
	}
}

// decodeEntitlementDirectory decodes a fetched entitlement key directory as the
// generated message, and its keys raw, one at a time: a key that breaks a rule is
// skipped and logged rather than failing the directory, and the private-member rule
// reads the members as served. A body that is not a JSON object, keys that are not a
// list, or no revocation_url is ErrDirectoryUnavailable.
func decodeEntitlementDirectory(f fetchedDocument) (*forav1.EntitlementKeyDirectory, []json.RawMessage, error) {
	var members map[string]json.RawMessage
	var keys []json.RawMessage
	if err := json.Unmarshal(f.body, &members); err != nil {
		return nil, nil, fmt.Errorf("%w: decode %s: %w", ErrDirectoryUnavailable, f.url, err)
	}
	if err := json.Unmarshal(members["keys"], &keys); members["keys"] != nil && err != nil {
		return nil, nil, fmt.Errorf("%w: decode %s keys: %w", ErrDirectoryUnavailable, f.url, err)
	}
	delete(members, "keys")
	dir := decodeMembers(members, &forav1.EntitlementKeyDirectory{})
	if dir.GetRevocationUrl() == "" {
		return nil, nil, fmt.Errorf("%w: %s names no revocation_url", ErrDirectoryUnavailable, f.url)
	}
	return dir, keys, nil
}

// entitlementDirectoryKey reads one directory key, or says why it is invalid: a private
// member, a key the one JWK decoder refuses (another type, a malformed x, or a point of
// low order, low_order_key), no valid not_before or not_after (wbaKeyWindow), or a kid
// that is not the key's RFC 7638 thumbprint.
func entitlementDirectoryKey(raw json.RawMessage) (*forav1.JsonWebKey, string) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, "not a JSON object"
	}
	for _, m := range privateKeyMembers {
		if _, has := members[m]; has {
			return nil, "carries the private member " + m
		}
	}
	var k forav1.JsonWebKey
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, &k); err != nil {
		return nil, "does not decode: " + err.Error()
	}
	pub, err := wbaPublicKey(&k)
	if err != nil {
		return nil, unusableKey(err)
	}
	if _, _, ok := wbaKeyWindow(&k); !ok {
		return nil, "has no valid not_before or not_after"
	}
	if thumb, err := helpers.Thumbprint(pub); err != nil || k.GetKid() != thumb {
		return nil, "has no kid, or a kid that is not its thumbprint"
	}
	return &k, ""
}

// unusableKey is the logged reason of a key the one JWK decoder refuses: the decoder's
// own message, and its reason token when it has one, such as low_order_key.
func unusableKey(err error) string {
	why := "is not a usable Ed25519 key: " + err.Error()
	if token := helpers.RefusalReason(err); token != "" {
		return why + " (" + token + ")"
	}
	return why
}
