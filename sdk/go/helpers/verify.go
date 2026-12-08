package helpers

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/clock"
)

// Pure RFC 9421 request verification: given the request, its exact body bytes,
// and the verifying public key, VerifyRequest enforces the FORA covered-component
// policy and the created/expires window, then checks the Ed25519 signature. It
// performs NO IO — key resolution is the caller's (the injected KeyResolver,
// keyresolver.go) and the body is supplied, not read off req.Body — so the server
// interceptor and a client verifying what it received share this logic, and the
// TypeScript port the edge runs matches it (reference-implementation ADR-020 §4).

// Verifier-side error sentinels.
var (
	ErrMissingSignatureInput         = errors.New("helpers: missing Signature-Input header")
	ErrMissingSignature              = errors.New("helpers: missing Signature header")
	ErrMissingContentDigest          = errors.New("helpers: missing Content-Digest header")
	ErrMalformedSignatureInput       = errors.New("helpers: malformed Signature-Input")
	ErrUnsupportedAlgorithm          = errors.New("helpers: unsupported alg (ed25519 only)")
	ErrDigestMismatch          error = &RefusalError{
		Reason: "digest_mismatch",
		Err:    errors.New("helpers: content-digest mismatch"),
	}
	ErrSignatureVerify          = errors.New("helpers: signature verification failed")
	ErrMissingRequiredComponent = errors.New("helpers: required covered component missing")
	ErrExpired                  = errors.New("helpers: signature expired")
	ErrFutureCreated            = errors.New("helpers: signature created in the future")
	ErrMissingCreated           = errors.New("helpers: missing created param")
	ErrMissingExpires           = errors.New("helpers: missing expires param")
	// ErrBrokenSignatureChain signals a signature that covers an earlier signature
	// incompletely or not at all as WG-01 §5.2.2 requires: it covers
	// "signature";key=X without "signature-input";key=X or without every component
	// X lists, or it names a label that is not a signature appearing before it on
	// the request. Covering an earlier signature is optional; covering one
	// partially is refused.
	ErrBrokenSignatureChain = errors.New("helpers: signature covers an earlier signature incompletely")
	// ErrTooManyHops signals that the number of signatures on a request exceeds
	// the verifier's configured MaxSignatures budget (Exchange hop bound).
	ErrTooManyHops = errors.New("helpers: signature count exceeds hop budget")
	// ErrSignatureLifetimeTooLong signals that a signature's declared window
	// (expires − created) exceeds MaxAcceptedSignatureLifetime or the verifier's
	// tighter MaxSignatureAge.
	ErrSignatureLifetimeTooLong = errors.New("helpers: signature lifetime exceeds max age")
)

// VerifyRequest verifies req+body against pub. body MUST be the exact bytes that
// produced the request payload. It verifies the FIRST signature label only — for
// a single-signer request that is the whole request; for a multisig request use
// VerifyMultisigRequest / VerifyMultisigRequestResolved.
func VerifyRequest(
	req *http.Request,
	body []byte,
	pub ed25519.PublicKey,
	opts VerifyOptions,
) (*VerifiedRequest, error) {
	if err := checkVerifyKey(pub); err != nil {
		return nil, err
	}
	return verifyFirstSignature(req, body, staticPub(pub), opts)
}

// checkVerifyKey refuses a request verification key of the wrong size.
func checkVerifyKey(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("helpers: public key length %d != %d", len(pub), ed25519.PublicKeySize)
	}
	return nil
}

// verifyFirstSignature verifies the first signature req carries, under the key resolve
// answers for it.
func verifyFirstSignature(
	req *http.Request, body []byte, resolve resolveFunc, opts VerifyOptions,
) (*VerifiedRequest, error) {
	allParams, sigMap, err := parseAllSignatures(req.Header)
	if err != nil {
		return nil, err
	}
	return verifySingleSignature(signatureCheck{
		req: req, params: allParams[0], sigMap: sigMap, body: body,
		resolve: resolve, opts: opts, sigCount: len(allParams),
	})
}

// resolveFunc adapts a fixed public key or a KeyResolver to the lookup shape
// verifySingleSignature needs: the key a keyid names in the key directory at the
// given https origin, the one the signature's own Signature-Agent member names.
type resolveFunc func(directory, keyID string) (ed25519.PublicKey, error)

func staticPub(pub ed25519.PublicKey) resolveFunc {
	return func(string, string) (ed25519.PublicKey, error) { return pub, nil }
}

// signatureCheck is one signature to judge: the request, the signature's parsed
// parameters, the raw signatures by label, the body, the key lookup, the caller's
// options, and sigCount, the number of signatures on the request.
type signatureCheck struct {
	req      *http.Request
	params   sigParams
	sigMap   map[string][]byte
	body     []byte
	resolve  resolveFunc
	opts     VerifyOptions
	sigCount int
}

// verifySingleSignature runs the full per-signature validation chain (alg, which
// when present must be ed25519; the Web Bot Auth tag; the FORA RPC components; the
// signature's own Signature-Agent member; entitlement coverage; the created/expires
// window; content-digest; then the key the member's directory publishes and the
// Ed25519 check over the signature base). Shared by the single-sig and multisig
// paths so both judge a signature by identical rules. sigCount is the number of
// signatures on the request: the legacy String form of Signature-Agent is accepted
// only when it is one.
func verifySingleSignature(c signatureCheck) (*VerifiedRequest, error) {
	if err := c.checkParameters(); err != nil {
		return nil, err
	}
	directory, err := c.checkRequest()
	if err != nil {
		return nil, err
	}
	return c.checkSignature(directory)
}

// checkParameters judges the signature's own parameters: its algorithm, its tag and
// the components it covers.
func (c signatureCheck) checkParameters() error {
	if !c.params.algAccepted() {
		return fmt.Errorf("%w: alg=%q", ErrUnsupportedAlgorithm, c.params.Alg)
	}
	if c.params.Tag != WBATag {
		return fmt.Errorf("%w: tag=%q", ErrSignatureTag, c.params.Tag)
	}
	return enforceRequiredComponents(c.params.Covered)
}

// checkRequest judges what the signature covers of the request: its Signature-Agent
// member, which it returns, the entitlement header, the created/expires window and
// the content digest.
func (c signatureCheck) checkRequest() (string, error) {
	now := clock.At(c.opts.Now)
	directory, err := signatureDirectory(c.req.Header, c.params, c.sigCount)
	if err != nil {
		return "", err
	}
	if err := enforceEntitlementCoverage(c.req.Header, c.params.Covered); err != nil {
		return "", err
	}
	limits := windowLimits{
		skew: tighten(c.opts.MaxFutureSkew, maxFutureSkew),
		age:  tighten(c.opts.MaxSignatureAge, MaxAcceptedSignatureLifetime),
	}
	if err := enforceCreatedExpires(c.params, now, limits); err != nil {
		return "", err
	}
	if err := verifyContentDigest(c.req.Header, c.body, c.params.Covered); err != nil {
		return "", err
	}
	return directory, nil
}

// checkSignature resolves the key the directory publishes for the signature's keyid and
// checks the Ed25519 signature over the signature base.
func (c signatureCheck) checkSignature(directory string) (*VerifiedRequest, error) {
	params := c.params
	pub, err := c.resolve(directory, params.KeyID)
	if err != nil {
		return nil, err
	}
	if err := checkVerifyKey(pub); err != nil {
		return nil, err
	}
	base, err := buildSignatureBase(c.req, params)
	if err != nil {
		return nil, err
	}
	sigBytes, ok := c.sigMap[params.Label]
	if !ok {
		return nil, fmt.Errorf("%w: label %q not in Signature", ErrMalformedSignatureInput, params.Label)
	}
	if !ed25519.Verify(pub, []byte(base), sigBytes) {
		return nil, ErrSignatureVerify
	}
	alg := params.Alg
	if params.AlgOmitted {
		alg = AlgEd25519
	}
	return &VerifiedRequest{
		KeyID:          params.KeyID,
		Algorithm:      alg,
		Label:          params.Label,
		Signature:      base64.StdEncoding.EncodeToString(sigBytes),
		Created:        params.Created,
		Expires:        params.Expires,
		PublicKey:      pub,
		SignatureAgent: directory,
		KeyDirectory:   keyDirectoryURL(directory),
	}, nil
}

func enforceRequiredComponents(covered []CoveredComponent) error {
	seen := make(map[string]bool, len(covered))
	for _, c := range covered {
		seen[strings.ToLower(c.Name)] = true
	}
	for _, need := range requiredCoveredComponents {
		if !seen[need] {
			return &MissingComponentError{Component: need}
		}
	}
	return nil
}

// enforceEntitlementCoverage requires the signature to commit to the
// entitlement-token header iff it is present (absent → no constraint; present
// without coverage → rejection, so an unsigned entitlement token cannot be
// slipped under a valid signature). Format-neutral: it checks coverage, never
// the token's contents, so it holds identically for JWT/opaque tokens.
func enforceEntitlementCoverage(h http.Header, covered []CoveredComponent) error {
	// Every field line under the name, joined — see entitlementValue for why the
	// first one alone is shadowable.
	if entitlementValue(h) == "" {
		return nil
	}
	for _, c := range covered {
		if strings.ToLower(c.Name) == entitlementHeaderLower {
			return nil
		}
	}
	return &MissingComponentError{Component: entitlementHeaderLower}
}

// windowLimits are the effective limits on a signature's window.
type windowLimits struct{ skew, age time.Duration }

func enforceCreatedExpires(p sigParams, now time.Time, limits windowLimits) error {
	if p.Created == 0 {
		return ErrMissingCreated
	}
	if p.Expires == 0 {
		return ErrMissingExpires
	}
	nowUnix := now.Unix()
	if p.Expires < nowUnix {
		return fmt.Errorf("%w: expires=%d now=%d", ErrExpired, p.Expires, nowUnix)
	}
	if p.Created > nowUnix+int64(limits.skew.Seconds()) {
		return fmt.Errorf("%w: created=%d now=%d", ErrFutureCreated, p.Created, nowUnix)
	}
	// Lifetime clamp: a signer-chosen far-future expires is a wide replay window.
	maxSec := int64(limits.age.Seconds())
	if lifetimeExceeds(p.Created, p.Expires, maxSec) {
		return fmt.Errorf(
			"%w: created=%d expires=%d max=%ds",
			ErrSignatureLifetimeTooLong, p.Created, p.Expires, maxSec,
		)
	}
	return nil
}

// lifetimeExceeds reports whether expires − created is more than maxSec. It
// subtracts from expires, which the callers hold positive, so a created far in the
// past cannot overflow the difference into an accepted one.
func lifetimeExceeds(created, expires, maxSec int64) bool {
	return created < expires-maxSec
}

func verifyContentDigest(h http.Header, body []byte, covered []CoveredComponent) error {
	need := false
	for _, c := range covered {
		if strings.EqualFold(c.Name, "content-digest") {
			need = true
			break
		}
	}
	if !need {
		return nil
	}
	raw := h.Get("Content-Digest")
	if raw == "" {
		return ErrMissingContentDigest
	}
	if strings.TrimSpace(raw) != ContentDigest(body) {
		return ErrDigestMismatch
	}
	return nil
}

// VerifyMultisigRequest verifies EVERY signature on req, resolving each one's key
// through resolve with the directory its own covered Signature-Agent member
// names, and returns the VerifiedRequest list in header order. It rejects a
// request carrying more signatures than the hop budget (VerifyOptions.MaxSignatures)
// before any crypto,
// then checks that every coverage of an earlier signature is complete (WG-01
// §5.2.2), then verifies each signature independently. A request is refused if
// any one signature fails. A signature need not cover another; one that does must
// cover it completely.
func VerifyMultisigRequest(
	req *http.Request,
	body []byte,
	resolve resolveFunc,
	opts VerifyOptions,
) ([]VerifiedRequest, error) {
	allParams, sigMap, err := parseAllSignatures(req.Header)
	if err != nil {
		return nil, err
	}
	if budget := hopBudget(opts.MaxSignatures); len(allParams) > budget {
		return nil, fmt.Errorf("%w: got %d max %d", ErrTooManyHops, len(allParams), budget)
	}
	if err := enforceEarlierCoverage(allParams); err != nil {
		return nil, err
	}
	verified := make([]VerifiedRequest, 0, len(allParams))
	for _, params := range allParams {
		v, verr := verifySingleSignature(signatureCheck{
			req: req, params: params, sigMap: sigMap, body: body,
			resolve: resolve, opts: opts, sigCount: len(allParams),
		})
		if verr != nil {
			return nil, verr
		}
		verified = append(verified, *v)
	}
	return verified, nil
}

// hopBudget is the number of signatures accepted: the caller's positive value, or
// DefaultMaxSignatures.
func hopBudget(maxSignatures int) int {
	if maxSignatures <= 0 {
		return DefaultMaxSignatures
	}
	return maxSignatures
}

// enforceEarlierCoverage applies WG-01 §5.2.2 to every signature that covers
// another: for each covered "signature";key=X, X must be a signature that appears
// earlier in Signature-Input, and the signature must also cover
// "signature-input";key=X and every component X lists. A covered
// "signature-input";key=X must likewise name an earlier signature. Labels carry no
// meaning beyond naming: sig1..sigN is a signer's convention, not a rule.
func enforceEarlierCoverage(allParams []sigParams) error {
	position := make(map[string]int, len(allParams))
	for i, p := range allParams {
		position[p.Label] = i
	}
	for i, p := range allParams {
		for _, c := range p.Covered {
			if err := checkCoveredSignature(allParams, position, i, c); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkCoveredSignature applies enforceEarlierCoverage to one covered component c of
// the signature at index i: nothing unless c is a "signature" or "signature-input" member.
func checkCoveredSignature(allParams []sigParams, position map[string]int, i int, c CoveredComponent) error {
	name := strings.ToLower(c.Name)
	if name != "signature" && name != "signature-input" {
		return nil
	}
	p := allParams[i]
	key := componentParam(c, "key")
	at, ok := position[key]
	if key == "" || !ok || at >= i {
		return fmt.Errorf("%w: %s covers %s;key=%q, which is not an earlier signature",
			ErrBrokenSignatureChain, p.Label, name, key)
	}
	if name == "signature" {
		return coversEarlierFully(p, allParams[at])
	}
	return nil
}

// coversEarlierFully reports whether p, which covers prev's Signature member, also
// covers prev's Signature-Input member and every component prev lists.
func coversEarlierFully(p, prev sigParams) error {
	link := CoveredComponent{Name: "signature-input", Params: []ComponentParam{{Key: "key", Val: prev.Label}}}
	if !coversComponent(p.Covered, link) {
		return fmt.Errorf("%w: %s covers signature;key=%q without signature-input;key=%q",
			ErrBrokenSignatureChain, p.Label, prev.Label, prev.Label)
	}
	for _, c := range prev.Covered {
		if !coversComponent(p.Covered, c) {
			return fmt.Errorf("%w: %s covers %s without %s, which %s lists",
				ErrBrokenSignatureChain, p.Label, prev.Label, renderComponent(c), prev.Label)
		}
	}
	return nil
}
