package connect

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"net/http"
	"strconv"
	"sync"
	"time"

	connectrpc "connectrpc.com/connect"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/clock"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// IssuerRecord is what an agent holds from one issuer, the host of the
// entitlement_endpoint it renews at: the entitlements that passed its checks, each with
// its expiry (VerifiedEntitlement.ExpiresAt), the status of the last renewal, when to
// renew next, the enrollment the issuer asked for, and the reason the last entitlement
// or renewal from this issuer was refused.
type IssuerRecord struct {
	Issuer       helpers.Host
	Entitlements []*helpers.VerifiedEntitlement
	Status       forav1.IssuanceStatus
	RenewAt      time.Time
	Enrollment   *forav1.Enrollment
	LastRefusal  string
}

// EntitlementStore keeps an agent's IssuerRecord per issuer. The SDK's default is
// NewMemoryEntitlementStore; a service that keeps entitlements across restarts plugs
// in its own persistence.
type EntitlementStore interface {
	Get(ctx context.Context, issuer helpers.Host) (IssuerRecord, bool, error)
	Put(ctx context.Context, rec IssuerRecord) error
	Delete(ctx context.Context, issuer helpers.Host) error
}

// NewMemoryEntitlementStore returns an EntitlementStore held in memory.
func NewMemoryEntitlementStore() EntitlementStore {
	return &memoryStore{records: map[helpers.Host]IssuerRecord{}}
}

type memoryStore struct {
	mu      sync.Mutex
	records map[helpers.Host]IssuerRecord
}

func (s *memoryStore) Get(_ context.Context, issuer helpers.Host) (IssuerRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[issuer]
	return rec, ok, nil
}

func (s *memoryStore) Put(_ context.Context, rec IssuerRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[rec.Issuer] = rec
	return nil
}

func (s *memoryStore) Delete(_ context.Context, issuer helpers.Host) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.records, issuer)
	return nil
}

// RenewerConfig is what a Renewer reads. Self is the agent's own host, the sub every
// entitlement it keeps must name. EntitlementKeys resolves the issuers' entitlement
// keys (resolvers.EntitlementKeyResolver). Read configures the fora.json read
// (resolvers.DiscoverIssuer), and ClientOptions the signed EntitlementService calls:
// the agent's signer and signature agent, and the trust. A nil Now means the wall
// clock.
type RenewerConfig struct {
	Store           EntitlementStore
	Self            helpers.Host
	EntitlementKeys helpers.KeySource
	Read            resolvers.ReadOptions
	ClientOptions   []ClientOption
	Now             func() time.Time
}

// Renewer keeps an agent's entitlements current. Each Renew reads the publisher's
// fora.json again, asks the endpoint it names for the agent's entitlements, keeps the
// ones that pass the agent's checks, and records in the store when to renew next. It
// never polls a key directory: it reads one only to check an entitlement it received.
type Renewer struct {
	cfg RenewerConfig
}

// NewRenewer returns a Renewer.
func NewRenewer(cfg RenewerConfig) *Renewer {
	cfg.Now = clock.Or(cfg.Now)
	return &Renewer{cfg: cfg}
}

// RenewResult is the outcome of one renewal: the issuance status the issuer answered,
// and the record the store now holds for that issuer.
type RenewResult struct {
	Status forav1.IssuanceStatus
	Record IssuerRecord
}

// defaultBackoff is when to try again after an outage that names no Retry-After.
const defaultBackoff = time.Minute

// reasonSigningFault is the refusal of a renewal the issuer answered unauthenticated:
// the agent's own signature, or its directory, is at fault.
const reasonSigningFault = "signing_fault"

// Renew renews the agent's entitlements for the site of contentURL. It returns the
// issuer's status and the record it stored:
//
//   - ISSUED: the entitlements that pass helpers.CheckReceivedEntitlement replace the
//     issuer's record; a refused one is dropped and its reason kept as LastRefusal.
//     RenewAt is renew_after, or at 50 to 80 percent of the shortest lifetime kept,
//     with jitter.
//   - ENROLLMENT_REQUIRED: the enrollment block (its enroll_uri on the endpoint's
//     origin) is recorded for the caller to show its human.
//   - PENDING: the entitlements held are kept, and RenewAt is renew_after.
//
// A refusal is returned as the error. permission_denied deletes the issuer's
// entitlements; unavailable and resource_exhausted keep them until they expire and set
// RenewAt from Retry-After, or a minute later; unauthenticated is a signing fault,
// refused with the reason signing_fault.
func (r *Renewer) Renew(ctx context.Context, contentURL string) (*RenewResult, error) {
	found, err := resolvers.DiscoverIssuer(ctx, contentURL, r.cfg.Read)
	if err != nil {
		return nil, err
	}
	client := NewEntitlementClient(found.Endpoint, r.cfg.ClientOptions...)
	issuer, err := helpers.ParseHost(client.issuer)
	if err != nil {
		return nil, err
	}
	rec, _, err := r.cfg.Store.Get(ctx, issuer)
	if err != nil {
		return nil, err
	}
	rec.Issuer = issuer
	res, err := client.IssueEntitlements(ctx)
	if err != nil {
		return nil, r.refusal(ctx, rec, err)
	}
	rec = r.record(ctx, rec, found, res)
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

// record applies an OK answer to the issuer's record.
func (r *Renewer) record(
	ctx context.Context, rec IssuerRecord, found *resolvers.IssuerDiscovery, res *forav1.IssueEntitlementsResponse,
) IssuerRecord {
	rec.Status = res.GetStatus()
	rec.Enrollment = res.GetEnrollment()
	rec.RenewAt = res.GetRenewAfter().AsTime()
	if res.GetRenewAfter() == nil {
		rec.RenewAt = time.Time{}
	}
	if rec.Status != forav1.IssuanceStatus_ISSUANCE_STATUS_ISSUED {
		return rec
	}
	rec.Entitlements, rec.LastRefusal = nil, ""
	for _, jwt := range res.GetEntitlements() {
		v, err := helpers.CheckReceivedEntitlement(ctx, jwt, helpers.ReceiptCheck{
			Self: r.cfg.Self, Publisher: found.Publisher, Manifest: found.Manifest,
			Keys: r.cfg.EntitlementKeys, Now: r.cfg.Now(),
		})
		if err != nil {
			rec.LastRefusal = helpers.RefusalReason(err)
			continue
		}
		rec.Entitlements = append(rec.Entitlements, v)
	}
	if rec.RenewAt.IsZero() {
		rec.RenewAt = renewalTime(rec.Entitlements)
	}
	return rec
}

// refusal applies a refused renewal to the issuer's record and returns the error.
func (r *Renewer) refusal(ctx context.Context, rec IssuerRecord, err error) error {
	var call *CallError
	if !errors.As(err, &call) {
		return err
	}
	switch call.Code {
	case connectrpc.CodePermissionDenied:
		if derr := r.cfg.Store.Delete(ctx, rec.Issuer); derr != nil {
			return errors.Join(err, derr)
		}
		return err
	case connectrpc.CodeUnavailable, connectrpc.CodeResourceExhausted:
		rec.RenewAt = r.cfg.Now().Add(retryAfter(call.Header))
		rec.LastRefusal = call.Code.String()
		return errors.Join(err, r.cfg.Store.Put(ctx, rec))
	case connectrpc.CodeUnauthenticated:
		return &helpers.RefusalError{Reason: reasonSigningFault, Err: err}
	}
	return err
}

// retryAfter is the delay a Retry-After header in seconds names, or defaultBackoff.
func retryAfter(h http.Header) time.Duration {
	if secs, err := strconv.Atoi(h.Get("Retry-After")); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return defaultBackoff
}

// renewalTime is when to renew ents: at 50 to 80 percent, with jitter, of the shortest
// lifetime, from iat to the entitlement's end. Nothing kept gives the zero time.
func renewalTime(ents []*helpers.VerifiedEntitlement) time.Time {
	var at time.Time
	for _, e := range ents {
		life := e.ExpiresAt.Sub(e.IssuedAt)
		t := e.IssuedAt.Add(life/2 + jitter(life*3/10))
		if at.IsZero() || t.Before(at) {
			at = t
		}
	}
	return at
}

// jitter is a random duration in [0, max].
func jitter(maxJitter time.Duration) time.Duration {
	if maxJitter <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxJitter)+1))
	if err != nil {
		return maxJitter / 2
	}
	return time.Duration(n.Int64())
}
