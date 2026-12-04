package helpers

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/harness"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
)

// Delegation chain cases — shared, signed, with declared outcomes.
//
// TestGenerateDelegationChains mints every case from fixed seeds and a fixed clock and
// requires testdata/delegation-chains.json to match; a mismatch leaves a .got file beside
// it (vectorio.Check). Every expected outcome is DECLARED in the case table from the
// profile text, never read back from VerifyDelegation; TestDelegationChainsReplay then
// drives the committed file through the verifier and fails on any disagreement. An
// Exchange's own tests, and the TypeScript and Python verifiers when they land, replay the
// same file. It is deliberately not named *-vectors.json: that suffix is the promise of
// tri-language replay, which the deferred ports cannot keep yet (see the delegation
// verifier DECISION in docs/sdk-parity-matrix.md).
//
// Every refusal declares token_index under the DelegationError.Token contract:
// 0 when the refusal is found while a token is decoded, before the chain depth
// is known (size, syntax, header and claim checks), otherwise the root-relative
// position, 1 for the root and depth for the terminal token.
//
// A case's mirrors are the plaintext Delegation fields an Exchange receives
// next to the token. Nothing in this repository reads them: the verifier takes
// only the token. Only an Exchange's own tests replay the mirrors, by sending
// the case's Delegation message and checking the offers come out as declared.
const delegationChainsPath = "testdata/delegation-chains.json"

// chainFileNote is written at the top of delegation-chains.json so a reader of
// the file sees the two contracts above without opening this generator.
const chainFileNote = "Signed delegation chain cases with declared outcomes; regenerate with scripts/vectors.sh. " +
	"expect.token_index is 0 when the refusal is found while decoding, before the chain depth is known " +
	"(size, syntax, header and claim checks), " +
	"otherwise the root-relative position, 1 for the root. " +
	"mirrors are the plaintext Delegation fields next to the token; " +
	"only an Exchange's own tests replay them, nothing in the protocol repository reads them."

type chainFile struct {
	Note  string      `json:"note"`
	Cases []chainCase `json:"cases"`
}

type chainTrust struct {
	Identity string `json:"identity"`
	KeyX     string `json:"key_x"` // base64url Ed25519 public key, the OKP "x"
}

type chainMirrors struct {
	Issuer          string   `json:"issuer"`
	PrincipalDomain string   `json:"principal_domain"`
	Scopes          []string `json:"scopes"`
	ExpiresAt       string   `json:"expires_at"`
}

type chainExpect struct {
	Valid      bool     `json:"valid"`
	Failure    string   `json:"failure,omitempty"`
	Token      int      `json:"token_index,omitempty"` // DelegationError.Token for a refusal
	RootIssuer string   `json:"root_issuer,omitempty"`
	Holder     string   `json:"holder,omitempty"`
	Scopes     []string `json:"scopes,omitempty"`
	ExpiresAt  string   `json:"expires_at,omitempty"`
	Depth      int      `json:"depth,omitempty"`
}

type chainCase struct {
	Name     string        `json:"name"`
	Note     string        `json:"note"`
	Token    string        `json:"token"`
	Trusted  []chainTrust  `json:"trusted"`
	Audience string        `json:"audience"`
	Holder   string        `json:"holder"`
	Now      string        `json:"now"`
	Mirrors  *chainMirrors `json:"mirrors,omitempty"`
	Expect   chainExpect   `json:"expect"`
}

func buildDelegationChains(t *testing.T) []chainCase {
	t.Helper()
	issuer, issuerPub := harness.KeyFromSeedBytes(fixedSeed(0xA1)).Pair()
	principal, principalPub := harness.KeyFromSeedBytes(fixedSeed(0xA2)).Pair()
	agent, agentPub := harness.KeyFromSeedBytes(fixedSeed(0xA3)).Pair()
	sub, subPub := harness.KeyFromSeedBytes(fixedSeed(0xA4)).Pair()
	_, holderPub := harness.KeyFromSeedBytes(fixedSeed(0xA5)).Pair()
	other, otherPub := harness.KeyFromSeedBytes(fixedSeed(0xA6)).Pair()
	issuer2, issuer2Pub := harness.KeyFromSeedBytes(fixedSeed(0xA7)).Pair() // the replacement key for iss
	_ = subPub
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	exp := float64(now.Add(time.Hour).Unix())
	expStr := now.Add(time.Hour).UTC().Format(time.RFC3339)
	nowStr := now.Format(time.RFC3339)
	nowF := float64(now.Unix())
	aud := []string{vectorio.ExchangeHost}
	const iss = "marketdata.example"
	trusted := []chainTrust{{Identity: iss, KeyX: base64.RawURLEncoding.EncodeToString(issuerPub)}}
	trustedBoth := slices.Concat(
		trusted,
		[]chainTrust{{Identity: iss, KeyX: base64.RawURLEncoding.EncodeToString(issuer2Pub)}},
	)
	trustedNew := trustedBoth[1:]
	trustedBy := func(tr []chainTrust) func(*chainCase) { return func(e *chainCase) { e.Trusted = tr } }
	holder := mustThumbprint(t, holderPub)
	thumb := func(pub ed25519.PublicKey) string { return mustThumbprint(t, pub) }
	keys := []ed25519.PrivateKey{issuer, principal, agent, sub}

	mint := func(depth int, scope string, specs ...tokenSpec) string {
		for len(specs) < depth {
			specs = append(specs, tokenSpec{})
		}
		return mintChain(t, keys[:depth], holderPub, iss, aud, scope, exp, specs)
	}
	ok := func(scopes []string, depth int) chainExpect {
		return chainExpect{
			Valid:      true,
			RootIssuer: iss,
			Holder:     holder,
			Scopes:     scopes,
			ExpiresAt:  expStr,
			Depth:      depth,
		}
	}
	okAt := func(scopes []string, depth int, expiresAt time.Time) chainExpect {
		e := ok(scopes, depth)
		e.ExpiresAt = expiresAt.UTC().Format(time.RFC3339)
		return e
	}
	fail := func(f DelegationFailure, token int) chainExpect {
		return chainExpect{Valid: false, Failure: string(f), Token: token}
	}
	c := func(name, note, token string, expect chainExpect) chainCase {
		return chainCase{
			Name:     name,
			Note:     note,
			Token:    token,
			Trusted:  trusted,
			Audience: vectorio.ExchangeHost,
			Holder:   holder,
			Now:      nowStr,
			Expect:   expect,
		}
	}
	with := func(cc chainCase, f func(*chainCase)) chainCase { f(&cc); return cc }

	// Parent substitution: a child minted under a root that names the principal,
	// re-attached to a root that names another key.
	otherRoot := mintChain(t, keys[:1], otherPub, iss, aud, "quote:*", exp, []tokenSpec{{}})
	// A child whose linkage is right but whose signature was made with another key.
	rootForPrincipal := mintChain(t, keys[:1], principalPub, iss, aud, "quote:*", exp, []tokenSpec{{}})
	forged := signCompact(
		t,
		other,
		map[string]any{"alg": "EdDSA", "typ": DelegationTokenType, "jwk": publicJWK(principalPub)},
		map[string]any{
			"iss":         thumb(principalPub),
			"aud":         aud,
			"exp":         exp,
			"cnf":         map[string]any{"jkt": holder},
			"scope":       "quote:*",
			"fora_parent": rootForPrincipal,
		},
	)
	ecJWK := map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"x":   "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
		"y":   "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
	}

	cases := []chainCase{
		c(
			"root_only_eddsa",
			"one token, alg EdDSA, holder bound to the request key",
			mint(1, "quote:* earnings:*"),
			ok([]string{"earnings:*", "quote:*"}, 1),
		),
		c(
			"root_only_ed25519",
			"one token, alg Ed25519 (RFC 9864)",
			mint(1, "quote:*", tokenSpec{alg: "Ed25519"}),
			ok([]string{"quote:*"}, 1),
		),
		c(
			"two_tokens",
			"root EdDSA, child Ed25519 narrowing scope",
			mint(
				2,
				"quote:* earnings:*",
				tokenSpec{},
				tokenSpec{alg: "Ed25519", claims: map[string]any{"scope": "earnings:*"}},
			),
			ok([]string{"earnings:*"}, 2),
		),
		c(
			"two_tokens_mixed_reverse",
			"root Ed25519, child EdDSA",
			mint(2, "quote:*", tokenSpec{alg: "Ed25519"}, tokenSpec{}),
			ok([]string{"quote:*"}, 2),
		),
		c(
			"three_tokens",
			"root, principal, agent",
			mint(3, "quote:*", tokenSpec{}, tokenSpec{}, tokenSpec{claims: map[string]any{"scope": "quote:AAPL"}}),
			ok([]string{"quote:AAPL"}, 3),
		),
		c(
			"four_tokens",
			"the deepest chain the profile allows",
			mint(
				4,
				"quote:*",
				tokenSpec{},
				tokenSpec{},
				tokenSpec{},
				tokenSpec{claims: map[string]any{"scope": "quote:AAPL"}},
			),
			ok([]string{"quote:AAPL"}, 4),
		),
		c(
			"five_tokens",
			"a fifth token is never decoded",
			mintChain(
				t,
				[]ed25519.PrivateKey{issuer, principal, agent, sub, other},
				holderPub,
				iss,
				aud,
				"quote:*",
				exp,
				[]tokenSpec{{}, {}, {}, {}, {}},
			),
			fail(DelegationTooDeep, 0),
		),
		c(
			"five_tokens_fifth_malformed",
			"the fifth token is not a compact JWS; depth is counted before it would be decoded, so the outcome is too_deep, "+
				"not malformed",
			mint(4, "quote:*", tokenSpec{claims: map[string]any{"fora_parent": "not-a-compact-jws"}}),
			fail(DelegationTooDeep, 0),
		),
		c(
			"jti_present",
			"jti is recommended and checked for shape only",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"jti": "md-2026-000481"}}),
			ok([]string{"quote:*"}, 1),
		),
		c(
			"jti_empty",
			"an empty jti is a bad claim",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"jti": ""}}),
			fail(DelegationBadClaim, 0),
		),
		c(
			"typ_missing",
			"typ fora-delegation+jwt is required on every token",
			mint(1, "quote:*", tokenSpec{header: map[string]any{"typ": nil}}),
			fail(DelegationBadTyp, 0),
		),
		c(
			"typ_wrong_on_child",
			"typ JWT on a child",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{header: map[string]any{"typ": "JWT"}}),
			fail(DelegationBadTyp, 0),
		),
		c(
			"root_typ_wrong_under_child",
			"typ JWT on the root under a valid child: every token's header is checked",
			mint(2, "quote:*", tokenSpec{header: map[string]any{"typ": "JWT"}}, tokenSpec{}),
			fail(DelegationBadTyp, 0),
		),
		c(
			"middle_typ_wrong",
			"typ JWT on the middle token of three",
			mint(3, "quote:*", tokenSpec{}, tokenSpec{header: map[string]any{"typ": "JWT"}}, tokenSpec{}),
			fail(DelegationBadTyp, 0),
		),
		c(
			"alg_es256",
			"only EdDSA and Ed25519 are accepted",
			mint(1, "quote:*", tokenSpec{alg: "ES256"}),
			fail(DelegationBadAlg, 0),
		),
		c(
			"crit_present",
			"the profile defines no critical header parameters",
			mint(1, "quote:*", tokenSpec{header: map[string]any{"crit": []string{"b64"}, "b64": false}}),
			fail(DelegationCritPresent, 0),
		),
		c(
			"iss_missing",
			"",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"iss": nil}}),
			fail(DelegationMissingClaim, 0),
		),
		c(
			"aud_missing",
			"",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"aud": nil}}),
			fail(DelegationMissingClaim, 0),
		),
		c(
			"cnf_missing",
			"",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"cnf": nil}}),
			fail(DelegationMissingClaim, 0),
		),
		c(
			"exp_missing",
			"",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"exp": nil}}),
			fail(DelegationMissingClaim, 0),
		),
		c(
			"exp_not_a_number",
			"exp as a string",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"exp": "1781787345"}}),
			fail(DelegationBadClaim, 0),
		),
		c(
			"exp_out_of_range",
			"exp 1e400 is not a finite number",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"exp": json.Number("1e400")}}),
			fail(DelegationBadClaim, 0),
		),
		c(
			"exp_inside_leeway",
			"59 seconds past exp is accepted; the returned expiry is still exp",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"exp": nowF - 59}}),
			okAt([]string{"quote:*"}, 1, now.Add(-59*time.Second)),
		),
		c(
			"exp_at_leeway",
			"60 seconds past exp is expired",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"exp": nowF - 60}}),
			fail(DelegationExpired, 1),
		),
		c(
			"nbf_inside_leeway",
			"nbf 60 seconds ahead is accepted",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"nbf": nowF + 60}}),
			ok([]string{"quote:*"}, 1),
		),
		c(
			"nbf_beyond_leeway",
			"nbf 61 seconds ahead is not yet valid",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"nbf": nowF + 61}}),
			fail(DelegationNotYetValid, 1),
		),
		c(
			"root_nbf_beyond_leeway",
			"nbf on the root only, under a valid child: time is checked on every token",
			mint(2, "quote:*", tokenSpec{claims: map[string]any{"nbf": nowF + 61}}, tokenSpec{}),
			fail(DelegationNotYetValid, 1),
		),
		c(
			"middle_nbf_beyond_leeway",
			"nbf on the middle token of three",
			mint(3, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"nbf": nowF + 61}}, tokenSpec{}),
			fail(DelegationNotYetValid, 2),
		),
		c(
			"child_expires_first",
			"the effective expiry is the earliest exp in the chain",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"exp": exp - 600}}),
			okAt([]string{"quote:*"}, 2, now.Add(50*time.Minute)),
		),
		c(
			"audience_other_recipient",
			"aud names another Exchange",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"aud": "eu.exchange.example"}}),
			fail(DelegationAudienceMismatch, 1),
		),
		c(
			"audience_case_and_443_fold",
			"Exchange.Example:443 names exchange.example",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"aud": "Exchange.Example:443"}}),
			ok([]string{"quote:*"}, 1),
		),
		c(
			"audience_not_bare_host",
			"a URL is not a recipient identity",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"aud": "https://exchange.example"}}),
			fail(DelegationBadClaim, 0),
		),
		c(
			"child_widens_audience",
			"a child adds a recipient its parent did not list",
			mint(
				2,
				"quote:*",
				tokenSpec{},
				tokenSpec{claims: map[string]any{"aud": []string{vectorio.ExchangeHost, "eu.exchange.example"}}},
			),
			fail(DelegationAudienceWidened, 2),
		),
		c(
			"child_narrows_audience",
			"a child drops one of the parent's recipients",
			mint(
				2,
				"quote:*",
				tokenSpec{claims: map[string]any{"aud": []string{vectorio.ExchangeHost, "eu.exchange.example"}}},
				tokenSpec{},
			),
			ok([]string{"quote:*"}, 2),
		),
		c(
			"untrusted_root",
			"the root is signed by a key that is not configured",
			mintChain(t, []ed25519.PrivateKey{other}, holderPub, iss, aud, "quote:*", exp, []tokenSpec{{}}),
			fail(DelegationBadSignature, 1),
		),
		with(
			c(
				"issuer_two_keys_old_signed",
				"two keys listed under one identity while a key is being replaced; the root signed with the old key verifies",
				mint(1, "quote:*"),
				ok([]string{"quote:*"}, 1),
			),
			trustedBy(trustedBoth),
		),
		with(
			c(
				"issuer_two_keys_new_signed",
				"two keys listed under one identity; the root signed with the new key verifies",
				mintChain(t, []ed25519.PrivateKey{issuer2}, holderPub, iss, aud, "quote:*", exp, []tokenSpec{{}}),
				ok([]string{"quote:*"}, 1),
			),
			trustedBy(trustedBoth),
		),
		with(
			c(
				"issuer_key_withdrawn",
				"only the new key is listed; a root signed with the withdrawn key is refused",
				mint(1, "quote:*"),
				fail(DelegationBadSignature, 1),
			),
			trustedBy(trustedNew),
		),
		c(
			"root_iss_not_configured",
			"root iss names an identity with no configured key",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"iss": "other.example"}}),
			fail(DelegationUntrustedIssuer, 1),
		),
		c(
			"root_signature_tampered",
			"the root payload was changed after signing",
			tamperPayload(t, mint(1, "quote:*")),
			fail(DelegationBadSignature, 1),
		),
		c(
			"child_signature_tampered",
			"the child payload was changed after signing",
			tamperPayload(t, mint(2, "quote:*")),
			fail(DelegationBadSignature, 2),
		),
		c(
			"child_iss_wrong",
			"signature and jwk linkage are valid but iss is not the signing key's thumbprint",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"iss": "thistlecomb"}}),
			fail(DelegationChildIssuerMismatch, 2),
		),
		c(
			"child_signed_by_other_key",
			"jwk and iss name the principal, the signature was made with another key",
			forged,
			fail(DelegationBadSignature, 2),
		),
		c(
			"parent_substituted",
			"a child re-attached to a different valid root",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"fora_parent": otherRoot}}),
			fail(DelegationJWKMismatch, 2),
		),
		c(
			"child_jwk_not_parents_cnf",
			"the child's jwk is not the key the parent's cnf.jkt names",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{header: map[string]any{"jwk": publicJWK(otherPub)}}),
			fail(DelegationJWKMismatch, 2),
		),
		c(
			"child_jwk_missing",
			"",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{header: map[string]any{"jwk": nil}}),
			fail(DelegationBadJWK, 2),
		),
		c(
			"child_jwk_not_ed25519",
			"an EC P-256 jwk",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{header: map[string]any{"jwk": ecJWK}}),
			fail(DelegationBadJWK, 2),
		),
		c(
			"root_jwk_ignored",
			"a jwk on the root is not read; the configured key verifies it",
			mint(1, "quote:*", tokenSpec{header: map[string]any{"jwk": publicJWK(otherPub)}}),
			ok([]string{"quote:*"}, 1),
		),
		c(
			"holder_mismatch",
			"the terminal cnf.jkt is not the key the request proved",
			mintChain(t, keys[:1], agentPub, iss, aud, "quote:*", exp, []tokenSpec{{}}),
			fail(DelegationHolderMismatch, 1),
		),
		c(
			"oversized_token",
			"a token over 32768 bytes is refused before parsing",
			mint(
				1,
				"quote:*",
				tokenSpec{
					claims: map[string]any{
						"fora_advisory": map[string]any{"pad": strings.Repeat("a", MaxDelegationTokenBytes)},
					},
				},
			),
			fail(DelegationOversized, 0),
		),
		c(
			"child_scope_outside_parent",
			"",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"scope": "credit:read"}}),
			fail(DelegationScopeWidened, 2),
		),
		c(
			"child_narrows_wildcard",
			"publisher:news:read under publisher:*:read",
			mint(2, "publisher:*:read", tokenSpec{}, tokenSpec{claims: map[string]any{"scope": "publisher:news:read"}}),
			ok([]string{"publisher:news:read"}, 2),
		),
		c(
			"child_wildcard_widens_parent",
			"publisher:news:* under publisher:*:read",
			mint(2, "publisher:*:read", tokenSpec{}, tokenSpec{claims: map[string]any{"scope": "publisher:news:*"}}),
			fail(DelegationScopeWidened, 2),
		),
		c(
			"child_without_scope",
			"a child with no scope grants no scoped access and is still valid",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"scope": nil}}),
			ok(nil, 2),
		),
		c(
			"child_exp_later_than_parent",
			"",
			mint(2, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"exp": exp + 1}}),
			fail(DelegationExpiryWidened, 2),
		),
		c(
			"spend_cap_unsupported",
			"this verifier enforces no cap, so a cap claim is refused rather than dropped",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"fora_max_spend_cents": 50000}}),
			fail(DelegationUnsupportedRestriction, 0),
		),
		c(
			"unknown_claim",
			"a claim the profile does not list is a restriction the verifier cannot evaluate",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"vendor:plan": "gold"}}),
			fail(DelegationUnknownClaim, 0),
		),
		c(
			"root_cap_unsupported",
			"a cap on the root under a clean child: claims are checked on every token",
			mint(2, "quote:*", tokenSpec{claims: map[string]any{"fora_max_spend_cents": 50000}}, tokenSpec{}),
			fail(DelegationUnsupportedRestriction, 0),
		),
		c(
			"root_unknown_claim",
			"an unknown claim on the root under a clean child",
			mint(2, "quote:*", tokenSpec{claims: map[string]any{"vendor:plan": "gold"}}, tokenSpec{}),
			fail(DelegationUnknownClaim, 0),
		),
		c(
			"middle_cap_unsupported",
			"a cap on the middle token of three",
			mint(3, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"fora_max_accesses": 10}}, tokenSpec{}),
			fail(DelegationUnsupportedRestriction, 0),
		),
		c(
			"middle_unknown_claim",
			"an unknown claim on the middle token of three",
			mint(3, "quote:*", tokenSpec{}, tokenSpec{claims: map[string]any{"vendor:plan": "gold"}}, tokenSpec{}),
			fail(DelegationUnknownClaim, 0),
		),
		c(
			"advisory_unknown_content_ignored",
			"",
			mint(
				1,
				"quote:*",
				tokenSpec{
					claims: map[string]any{
						"fora_advisory": map[string]any{"vendor": "x", "plan": map[string]any{"tier": 2}},
					},
				},
			),
			ok([]string{"quote:*"}, 1),
		),
		c(
			"advisory_shadows_profile_claim",
			"scope inside fora_advisory",
			mint(1, "quote:*", tokenSpec{claims: map[string]any{"fora_advisory": map[string]any{"scope": "*"}}}),
			fail(DelegationAdvisoryShadowsClaim, 0),
		),
		with(
			c(
				"mirrors_disagree_no_effect",
				"plaintext Delegation fields that disagree with the signed chain change nothing; an Exchange verifies the chain "+
					"and never reads them for trust",
				mint(1, "quote:*"),
				ok([]string{"quote:*"}, 1),
			),
			func(e *chainCase) {
				e.Mirrors = &chainMirrors{
					Issuer:          "attacker.example",
					PrincipalDomain: "attacker.example",
					Scopes:          []string{"*"},
					ExpiresAt:       "2099-01-01T00:00:00Z",
				}
			},
		),
	}
	// Raw-byte syntax cases: a valid signature over bytes the JSON marshaller
	// never produces, so only the syntax checks can refuse them.
	rawHeader := `{"alg":"EdDSA","typ":"fora-delegation+jwt"}`
	rawPayload := `{"iss":"` + iss + `","aud":["` + vectorio.ExchangeHost + `"],"exp":` + fmt.Sprintf(
		"%d",
		int64(exp),
	) + `,"scope":"quote:*","cnf":{"jkt":"` + holder + `"}}`
	rawGood := signCompactRaw(issuer, rawHeader, rawPayload)
	cases = append(
		cases,
		c("raw_baseline", "the raw-signed root every raw syntax case starts from", rawGood, ok([]string{"quote:*"}, 1)),
		c(
			"payload_trailing_object",
			"a second JSON object after the claims object, under a valid signature",
			signCompactRaw(issuer, rawHeader, rawPayload+` {"scope":"*"}`),
			fail(DelegationMalformed, 0),
		),
		c(
			"payload_trailing_text",
			"text after the claims object, under a valid signature",
			signCompactRaw(issuer, rawHeader, rawPayload+`junk`),
			fail(DelegationMalformed, 0),
		),
		c(
			"payload_not_object",
			"a JSON array as payload",
			signCompactRaw(issuer, rawHeader, `[1]`),
			fail(DelegationMalformed, 0),
		),
		c(
			"header_b64_false",
			"RFC 7797 b64:false without crit",
			signCompactRaw(issuer, `{"alg":"EdDSA","typ":"fora-delegation+jwt","b64":false}`, rawPayload),
			fail(DelegationMalformed, 0),
		),
		c("signature_crlf", "CR LF appended to the signature segment", rawGood+"\r\n", fail(DelegationMalformed, 0)),
		c(
			"signature_padded",
			"a padding character in the signature segment",
			rawGood+"=",
			fail(DelegationMalformed, 0),
		),
		c(
			"exp_beyond_numeric_date_range",
			"exp 1e100 is finite but no date the profile can return",
			signCompactRaw(issuer, rawHeader, strings.Replace(rawPayload, fmt.Sprintf("%d", int64(exp)), "1e100", 1)),
			fail(DelegationBadClaim, 0),
		),
		c(
			"exp_negative",
			"",
			signCompactRaw(issuer, rawHeader, strings.Replace(rawPayload, fmt.Sprintf("%d", int64(exp)), "-1", 1)),
			fail(DelegationBadClaim, 0),
		),
		c(
			"exp_at_numeric_date_max",
			"253402300799 is the last accepted second",
			signCompactRaw(
				issuer,
				rawHeader,
				strings.Replace(rawPayload, fmt.Sprintf("%d", int64(exp)), "253402300799", 1),
			),
			okAt([]string{"quote:*"}, 1, time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)),
		),
	)
	cases = append(cases, documentedChains(t)...)
	return cases
}

func TestGenerateDelegationChains(t *testing.T) {
	vectorio.Require(t, delegationChainsPath, chainFile{Note: chainFileNote, Cases: buildDelegationChains(t)})
}
