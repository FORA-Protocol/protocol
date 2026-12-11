package connect

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/clock"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/coalesce"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/jitter"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// SiteIssuer is the key of an IssuerRecord: the host of the entitlement_endpoint an
// agent renews at, and the publisher whose site's fora.json named it. An agent checks a
// received entitlement against that publisher's fora.json, so the entitlements kept
// through one site are held apart from those kept through another site that names the
// same endpoint, and a refusal through one site changes only that site's record.
type SiteIssuer struct {
	Issuer    helpers.Host
	Publisher helpers.Host
}

// String renders k for logs and errors: the issuer's host, " for ", and the
// publisher's host.
func (k SiteIssuer) String() string {
	return k.Issuer.String() + " for " + k.Publisher.String()
}

// IssuerRecord is what an agent holds from one issuer for one publisher's site (Key):
// the entitlements that passed its checks, each with its expiry
// (VerifiedEntitlement.ExpiresAt), the status of the last renewal, when to renew next,
// and the enrollment the issuer asked for.
//
// RenewAt is the issuer's renew_after when it named one. Without one, an ISSUED answer
// times it from the entitlements kept (Renewer.Renew), and leaves it the zero time
// when it kept none; a PENDING or ENROLLMENT_REQUIRED answer leaves it the zero time.
// A zero RenewAt is no time at all: when to ask again is the caller's choice.
//
// LastRefusal holds one of two kinds of value. After an ISSUED renewal it is the
// helpers.CheckReason token the agent's checks refused the last refused entitlement
// with, or empty when they kept every one. After a renewal the issuer refused as
// unavailable or resource_exhausted it is that Connect code's name, as the String
// method of CallError.Code renders it. A PENDING or ENROLLMENT_REQUIRED answer and a
// renewal refused otherwise leave it as it was, and permission_denied deletes the
// record.
type IssuerRecord struct {
	Key          SiteIssuer
	Entitlements []*helpers.VerifiedEntitlement
	Status       forav1.IssuanceStatus
	RenewAt      time.Time
	Enrollment   *forav1.Enrollment
	LastRefusal  string
}

// EntitlementStore keeps an agent's IssuerRecord per SiteIssuer: per issuer and the
// publisher whose site named it. Put stores rec under rec.Key. The SDK's default is
// NewMemoryEntitlementStore; a service that keeps entitlements across restarts plugs
// in its own persistence.
type EntitlementStore interface {
	Get(ctx context.Context, key SiteIssuer) (IssuerRecord, bool, error)
	Put(ctx context.Context, rec IssuerRecord) error
	Delete(ctx context.Context, key SiteIssuer) error
}

// NewMemoryEntitlementStore returns an EntitlementStore held in memory.
func NewMemoryEntitlementStore() EntitlementStore {
	return &memoryStore{records: map[SiteIssuer]IssuerRecord{}}
}

type memoryStore struct {
	mu      sync.Mutex
	records map[SiteIssuer]IssuerRecord
}

func (s *memoryStore) Get(_ context.Context, key SiteIssuer) (IssuerRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[key]
	return rec, ok, nil
}

func (s *memoryStore) Put(_ context.Context, rec IssuerRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[rec.Key] = rec
	return nil
}

func (s *memoryStore) Delete(_ context.Context, key SiteIssuer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.records, key)
	return nil
}

// RenewerConfig is what a Renewer reads. Store keeps its records; a nil Store is a
// NewMemoryEntitlementStore of its own. EntitlementKeys resolves the issuers'
// entitlement keys (resolvers.EntitlementKeyResolver), and is required: without it no
// entitlement can be checked. ClientOptions configure the signed EntitlementService
// calls (the agent's signer and signature agent) and the network both they and the
// fora.json read (resolvers.DiscoverIssuer) go over: each is a host a publisher named,
// so both take the leg an offer-derived call takes, with WithPeerTransport,
// WithGuardedBaseTransport and WithRootCAs as for that leg. The agent's own host, the
// sub every entitlement it keeps must name, is the host of the directory its signature
// agent names (WithSignatureAgent), the host an issuer identifies it by. The
// entitlement key reads go over EntitlementKeys' own client, which ClientOptions do not
// configure. A nil Now means the wall clock.
type RenewerConfig struct {
	Store           EntitlementStore
	EntitlementKeys helpers.KeySource
	ClientOptions   []ClientOption
	Now             func() time.Time
}

// Renewer keeps an agent's entitlements current. Each Renew reads the publisher's
// fora.json again, asks the endpoint it names for the agent's entitlements, keeps the
// ones that pass the agent's checks, and records in the store when to renew next. It
// never polls a key directory: it reads one only to check an entitlement it received.
type Renewer struct {
	cfg RenewerConfig
	// self is the agent's own host (signerHost), and limit the bound of one shared
	// renewal.
	self  helpers.Host
	limit time.Duration
	// read is the fora.json read, and rpc and rpcOptions the signed client and the
	// Connect options of every EntitlementClient a renewal makes: all on the
	// offer-derived leg, built once, so renewals reuse its connections.
	read       resolvers.ReadOptions
	rpc        *http.Client
	rpcOptions []connectrpc.ClientOption
	// inFlight coalesces the renewals of one record, keyed by its SiteIssuer: the
	// calls that ask for its renewal while one is running share that one's answer, so
	// neither a second call to the issuer nor a write of a record read before the
	// first one's.
	inFlight coalesce.Group[*RenewResult]
}

// NewRenewer returns a Renewer. It builds the network leg of cfg.ClientOptions once,
// and every renewal goes over it. A nil cfg.Store is a NewMemoryEntitlementStore. It
// takes the agent's own host from the signature agent of cfg.ClientOptions, and refuses
// to build a Renewer, with a CallError of kind CallMalformed that carries the reason,
// when that names no directory it can read (signature_agent_required,
// signature_agent_not_origin or signature_agent_not_key_directory), or when
// cfg.EntitlementKeys is nil (entitlement_keys_required).
func NewRenewer(cfg RenewerConfig) (*Renewer, error) {
	const op = "new renewer"
	cfg.Now = clock.Or(cfg.Now)
	if cfg.Store == nil {
		cfg.Store = NewMemoryEntitlementStore()
	}
	if cfg.EntitlementKeys == nil {
		return nil, refused(op, reasonEntitlementKeysRequired,
			errors.New("no key source for the issuers' entitlement keys (RenewerConfig.EntitlementKeys)"))
	}
	client := resolvedConfig(cfg.ClientOptions...)
	self, err := signerHost(op, client.signatureAgent)
	if err != nil {
		return nil, err
	}
	peer := client.peerRoundTripper()
	return &Renewer{
		cfg:        cfg,
		self:       self,
		limit:      renewalSteps * client.peerTimeout(),
		read:       client.peerReadOptions(peer),
		rpc:        offerDerivedClient(client, peer),
		rpcOptions: rpcOptions(client),
	}, nil
}

// RenewResult is the outcome of one renewal: the issuance status the issuer answered,
// and the record the store now holds for that issuer and the site's publisher.
type RenewResult struct {
	Status forav1.IssuanceStatus
	Record IssuerRecord
}

// defaultBackoff is when to try again after an outage that names no Retry-After.
const defaultBackoff = time.Minute

// maxRetryAfter bounds the delay a Retry-After header sets: a day.
const maxRetryAfter = 24 * time.Hour

// renewalSteps is the bound of one shared renewal, which no single caller's deadline
// can bound, counted in what one call on the leg is allowed (peerTimeout): one for the
// issuer call, and two for checking what it answered, the time of an entitlement key
// directory read and its revocation list read. Those reads go over the key source's
// own client (RenewerConfig.EntitlementKeys), not this leg, so the bound leaves them
// that time and does not set their timeout.
const renewalSteps = 3

// reasonEntitlementKeysRequired is the refusal of a Renewer configured with no key
// source for the issuers' entitlement keys.
const reasonEntitlementKeysRequired = "entitlement_keys_required"

// reasonSigningFault is the refusal of a renewal the issuer answered unauthenticated:
// the agent's own signature, or its directory, is at fault.
const reasonSigningFault = "signing_fault"

// Renew renews the agent's entitlements for the site of contentURL. It returns the
// issuer's status and the record it stored, keyed by the endpoint's host and the
// site's publisher (SiteIssuer), so a renewal through one site never changes the
// record of another site that names the same endpoint:
//
//   - ISSUED: the entitlements that pass helpers.CheckReceivedEntitlement replace the
//     record; a refused one is dropped and its reason kept as LastRefusal.
//     RenewAt is renew_after, or at 50 to 80 percent of the shortest lifetime kept,
//     with jitter. An entitlement the agent cannot check, because its key directory
//     or revocation list cannot be read (directory_unavailable) or the renewal's time
//     ran out, is no verdict on it: the renewal fails with that error and the record
//     held is kept as it was.
//   - ENROLLMENT_REQUIRED: the enrollment block (its enroll_uri on the endpoint's
//     origin) is recorded for the caller to show its human.
//   - PENDING: the entitlements held are kept, and RenewAt is renew_after.
//
// A refusal is returned as the error. permission_denied deletes the record, and with
// it the entitlements held for this site; unavailable and resource_exhausted keep them
// until they expire and set RenewAt from Retry-After, as seconds or an HTTP date, at
// most maxRetryAfter (a day) ahead, or a minute later when it names no delay ahead;
// unauthenticated is a signing fault, refused with the reason signing_fault.
//
// A failure is a *CallError, as the package's other calls report one, with its cause
// in the chain. A failed issuer call is the CallError IssueEntitlements returns, whose
// Code is the issuer's and whose kind is the one the package gives that code:
// CallRefused for permission_denied and unauthenticated, CallUnreachable for
// unavailable, and CallTooLarge for resource_exhausted. For unauthenticated its Err is
// a helpers.RefusalError with the reason signing_fault, which wraps the issuer's error.
// A contentURL that is not an https URL, a fora.json of a version this SDK does not
// read, or a site that names no usable endpoint is CallNotSent, final. A fora.json that
// cannot be read, or an entitlement that cannot be checked, is CallUnreachable, worth
// retrying. The error of the caller's store, a panic in it or in its key source, and
// the caller's own context's error when it ends first are returned as they are, except
// that a store error while a refusal is applied to the record is joined with that
// refusal's CallError (errors.Join).
//
// The renewals of one record run one at a time: a call that asks while one is running
// shares its answer, and the record is read after the issuer answers. The shared
// renewal does not end with the first caller's context; each caller stops waiting when
// its own context ends. It is bounded by three times what one call on the leg is
// allowed, WithHTTPClient's Timeout or else DefaultCallTimeout: one for the issuer
// call, and two for checking what it answered. The checks read keys through
// cfg.EntitlementKeys, over that key source's own client and its timeout, not over
// this leg, and the reads of every issuer the answer names share those two. A renewal
// still checking when the bound ends fails as CallUnreachable, with the renewal's
// deadline in its chain, and keeps the record held, so a key source whose reads can
// take longer needs a client timeout that fits.
func (r *Renewer) Renew(ctx context.Context, contentURL string) (*RenewResult, error) {
	found, err := resolvers.DiscoverIssuer(ctx, contentURL, r.read)
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, readFailure(renewOp, err,
			helpers.ErrInvalidHost, resolvers.ErrManifestVersionRefused, helpers.ErrNoEntitlementEndpoint)
	}
	// The renewals are coalesced by the key the store keeps the record under.
	key := SiteIssuer{Issuer: found.Endpoint.Host(), Publisher: found.Publisher}
	res, err := r.inFlight.Do(ctx, key.String(), r.limit, func(ctx context.Context) (*RenewResult, error) {
		return r.renew(ctx, key, newEntitlementClient(found.Endpoint, r.rpc, r.rpcOptions), found)
	})
	if err != nil {
		return nil, err
	}
	out := *res
	return &out, nil
}

// renewOp names a renewal's failures.
const renewOp = "renew"

// renew asks the issuer at client for the agent's entitlements, and applies the
// answer to key's record, read from the store once the issuer has answered.
func (r *Renewer) renew(
	ctx context.Context, key SiteIssuer, client *EntitlementClient, found *resolvers.IssuerDiscovery,
) (*RenewResult, error) {
	res, err := client.IssueEntitlements(ctx)
	if err != nil {
		return nil, r.refusal(ctx, key, err)
	}
	rec, _, err := r.cfg.Store.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	rec.Key = key
	if rec, err = r.record(ctx, rec, found, res); err != nil {
		return nil, err
	}
	if err := r.cfg.Store.Put(ctx, rec); err != nil {
		return nil, err
	}
	return &RenewResult{Status: res.GetStatus(), Record: rec}, nil
}

// RenewOnDenial renews the site's entitlements when a purchase was denied
// ENTITLEMENT_INVALID, which is the normal course after an issuer revokes a shared key,
// and does nothing for any other reason.
func (r *Renewer) RenewOnDenial(ctx context.Context, contentURL string, reason forav1.DenialReason) (
	*RenewResult, error,
) {
	if reason != forav1.DenialReason_DENIAL_REASON_ENTITLEMENT_INVALID {
		return nil, nil
	}
	return r.Renew(ctx, contentURL)
}

// record applies an OK answer to the record. It fails, and changes nothing,
// when an entitlement cannot be checked: its key could not be read, or ctx ended.
func (r *Renewer) record(
	ctx context.Context, rec IssuerRecord, found *resolvers.IssuerDiscovery, res *forav1.IssueEntitlementsResponse,
) (IssuerRecord, error) {
	rec.Status = res.GetStatus()
	rec.Enrollment = res.GetEnrollment()
	rec.RenewAt = res.GetRenewAfter().AsTime()
	if res.GetRenewAfter() == nil {
		rec.RenewAt = time.Time{}
	}
	if rec.Status != forav1.IssuanceStatus_ISSUANCE_STATUS_ISSUED {
		return rec, nil
	}
	kept, lastRefusal, err := r.check(ctx, found, res.GetEntitlements())
	if err != nil {
		return IssuerRecord{}, err
	}
	rec.Entitlements, rec.LastRefusal = kept, lastRefusal
	if rec.RenewAt.IsZero() {
		rec.RenewAt = renewalTime(rec.Entitlements)
	}
	return rec, nil
}

// check runs the agent's checks on each received entitlement, and returns the ones
// that pass and the reason the last refused one was refused. An entitlement it cannot
// check is an error, not a refusal.
func (r *Renewer) check(ctx context.Context, found *resolvers.IssuerDiscovery, jwts []string) (
	kept []*helpers.VerifiedEntitlement, lastRefusal string, err error,
) {
	for _, jwt := range jwts {
		v, cerr := helpers.CheckReceivedEntitlement(ctx, jwt, helpers.ReceiptCheck{
			Self: r.self, Publisher: found.Publisher, Manifest: found.Manifest,
			Keys: r.cfg.EntitlementKeys, Now: r.cfg.Now(),
		})
		switch {
		case cerr == nil:
			kept = append(kept, v)
		case ctx.Err() != nil:
			return nil, "", &CallError{Kind: CallUnreachable, Op: renewOp, Err: fmt.Errorf("%w: %w", ctx.Err(), cerr)}
		case helpers.RefusalReason(cerr) == string(helpers.ReasonDirectoryUnavailable):
			return nil, "", &CallError{
				Kind: CallUnreachable, Op: renewOp, Err: fmt.Errorf("an entitlement could not be checked: %w", cerr),
			}
		default:
			lastRefusal = helpers.RefusalReason(cerr)
		}
	}
	return kept, lastRefusal, nil
}

// refusal applies a refused renewal to key's record, read once the issuer has
// answered, and returns the error.
func (r *Renewer) refusal(ctx context.Context, key SiteIssuer, err error) error {
	var call *CallError
	if !errors.As(err, &call) {
		return err
	}
	switch call.Code {
	case connectrpc.CodePermissionDenied:
		if derr := r.cfg.Store.Delete(ctx, key); derr != nil {
			return errors.Join(err, derr)
		}
		return err
	case connectrpc.CodeUnavailable, connectrpc.CodeResourceExhausted:
		rec, _, gerr := r.cfg.Store.Get(ctx, key)
		if gerr != nil {
			return errors.Join(err, gerr)
		}
		rec.Key = key
		now := r.cfg.Now()
		rec.RenewAt = now.Add(retryAfter(call.Header, now))
		rec.LastRefusal = call.Code.String()
		if perr := r.cfg.Store.Put(ctx, rec); perr != nil {
			return errors.Join(err, perr)
		}
		return err
	case connectrpc.CodeUnauthenticated:
		// The token goes on the CallError's Err, so the error stays the CallError, as
		// every refusal of this package that carries a token is.
		signed := *call
		signed.Err = &helpers.RefusalError{Reason: reasonSigningFault, Err: call.Err}
		return &signed
	}
	return err
}

// retryAfter is the delay a Retry-After header names, in either form RFC 9110 section
// 10.2.3 allows: delay-seconds, or an HTTP date, measured from now. The delay is at
// most maxRetryAfter; a header that names no delay ahead of now gives defaultBackoff.
func retryAfter(h http.Header, now time.Time) time.Duration {
	v := h.Get("Retry-After")
	var d time.Duration
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		d = time.Duration(min(secs, int64(maxRetryAfter/time.Second))) * time.Second
	} else if at, err := http.ParseTime(v); err == nil {
		d = at.Sub(now)
	}
	if d <= 0 {
		return defaultBackoff
	}
	return min(d, maxRetryAfter)
}

// renewalTime is when to renew ents: at 50 to 80 percent, with jitter, of the shortest
// lifetime, from iat to the entitlement's end. Nothing kept gives the zero time.
func renewalTime(ents []*helpers.VerifiedEntitlement) time.Time {
	var at time.Time
	for _, e := range ents {
		life := e.ExpiresAt.Sub(e.IssuedAt)
		t := e.IssuedAt.Add(life/2 + jitter.Within(0, life*3/10))
		if at.IsZero() || t.Before(at) {
			at = t
		}
	}
	return at
}
