package helpers

import (
	"crypto"
	"crypto/rand"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/clock"
)

// defaultMaxPackedEntitlements is the most entitlements a presentation packs
// when the recipient's fora.json publishes no max_packed_entitlements.
const defaultMaxPackedEntitlements = 5

// MaxPackedEntitlements returns the presentation cap an Exchange publishes in
// its fora.json, 5 when it publishes none or a value below 1.
func MaxPackedEntitlements(m *forav1.WellKnownManifest) int {
	return packedCap(int(m.GetMaxPackedEntitlements()))
}

// packedCap is the presentation cap n states: n itself, or 5 when n is 0 or below.
// It is the one reading of a cap, for the published one, the packer's and the
// verifier's.
func packedCap(n int) int {
	if n < 1 {
		return defaultMaxPackedEntitlements
	}
	return n
}

// Presentation is what PackPresentation signs. Key is a key the agent lists in
// its WBA directory, an Ed25519 crypto.Signer such as an ed25519.PrivateKey, and
// Agent the agent's host, Requester.domain. Audience is the one recipient: the
// Exchange on a direct call, or the Broker's identity host through a Broker.
// Entitlements are the entitlement JWTs the caller chose, in its order of
// preference. MaxPacked is the caller's cap, at or below the recipient's
// (MaxPackedEntitlements); 0 or below means 5. ID is the jti; an empty ID gets a fresh
// random one. A zero Now means the wall clock, and a zero Lifetime 300 seconds,
// the most allowed.
type Presentation struct {
	Key          crypto.Signer
	Agent        Host
	Audience     Host
	Entitlements []string
	MaxPacked    int
	ID           string
	Now          time.Time
	Lifetime     time.Duration
}

// PackPresentation signs one fora-presentation+jwt and returns the Delegation
// that carries it, for Requester.delegation. The presentation has iss Agent, aud
// Audience as one string, iat now, exp at most 300 seconds later, a jti, and
// fora_ent: the entitlements as strings with their exact bytes, in the caller's
// order. It adds no nbf, sub or scope, and the delegation no links.
//
// It applies no selection of its own and never trims: more entitlements than
// the cap, one entitlement twice, or a delegation over 32768 bytes serialized
// is refused.
func PackPresentation(p Presentation) (*forav1.Delegation, error) {
	if err := checkPresentationInput(p); err != nil {
		return nil, err
	}
	lifetime := p.Lifetime
	if lifetime == 0 {
		lifetime = presentationMaxLifetime
	}
	if lifetime < time.Second || lifetime > presentationMaxLifetime {
		return nil, refuseCheck(ReasonInvalidInput, "a presentation lives 1 to 300 seconds")
	}
	now := clock.At(p.Now)
	signed, err := signProfileToken(PresentationTokenType, p.Key, presentationClaims{
		Iss: p.Agent.String(),
		Aud: p.Audience.String(),
		Iat: jwt.NewNumericDate(now),
		Exp: jwt.NewNumericDate(now.Add(lifetime)),
		Jti: tokenID(p.ID),
		Ent: append([]string{}, p.Entitlements...),
	})
	if err != nil {
		return nil, err
	}
	d := &forav1.Delegation{Presentation: signed}
	if err := checkDelegationSize(d); err != nil {
		return nil, err
	}
	return d, nil
}

// checkPresentationInput refuses missing hosts, an empty entitlement, more
// entitlements than the cap and a duplicate.
func checkPresentationInput(p Presentation) error {
	if p.Agent.IsZero() || p.Audience.IsZero() || p.Key == nil {
		return refuseCheck(ReasonInvalidInput, "Key, Agent and Audience are required")
	}
	for _, e := range p.Entitlements {
		if e == "" {
			return refuseCheck(ReasonInvalidInput, "an entitlement is empty")
		}
	}
	return checkPacked(p.Entitlements, packedCap(p.MaxPacked))
}

// checkDelegationSize refuses a delegation over 32768 bytes serialized, ext
// included: the size every party checks before it parses anything.
func checkDelegationSize(d *forav1.Delegation) error {
	if n := proto.Size(d); n > MaxDelegationTokenBytes {
		return refuseCheck(ReasonDelegationTooLarge, "%d bytes, limit %d", n, MaxDelegationTokenBytes)
	}
	return nil
}

// tokenID is id, or a fresh random jti when id is empty.
func tokenID(id string) string {
	if id != "" {
		return id
	}
	return rand.Text()
}
