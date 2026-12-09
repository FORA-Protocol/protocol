package helpers

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/FORA-Protocol/protocol/sdk/go/internal/keylen"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/wbadir"
)

// AlgEd25519 is the RFC 9421 alg value for Ed25519 signatures.
const AlgEd25519 = "ed25519"

// BrokerKeyIDPrefix was the keyID prefix that marked a broker relay key on the
// wire (shape "broker.<instance>.<rotation>").
//
// Deprecated: a keyid is the RFC 7638 thumbprint of the signing key, and every
// signature's key is resolved in the directory its own Signature-Agent member
// names, so nothing reads a relay prefix any more.
const BrokerKeyIDPrefix = "broker."

// Signer performs the raw crypto half of RFC 9421 request signing. The SDK
// builds the signature base (covered components + parameters); the Signer signs
// exactly those bytes. Splitting it this way means a KMS/HSM/remote signer
// satisfies the same interface and the SDK never sees the private key — custody
// stays with the application (reference-implementation ADR-020 §3).
type Signer interface {
	// KeyID is the RFC 9421 keyid the verifier resolves a public key for.
	KeyID() string
	// Algorithm is the RFC 9421 alg value (e.g. AlgEd25519).
	Algorithm() string
	// Sign returns the signature over the signature base. ctx lets a remote
	// signer carry deadlines/cancellation; local signers ignore it.
	Sign(ctx context.Context, signatureBase []byte) ([]byte, error)
}

// ed25519Signer is the built-in local Ed25519 signer.
type ed25519Signer struct {
	keyID string
	priv  ed25519.PrivateKey
}

// NewEd25519Signer wraps an in-memory Ed25519 private key as a Signer. For
// KMS/HSM custody, implement Signer directly instead.
func NewEd25519Signer(keyID string, priv ed25519.PrivateKey) (Signer, error) {
	if keyID == "" {
		return nil, fmt.Errorf("helpers: signer keyID is empty")
	}
	if err := keylen.Private(priv); err != nil {
		return nil, err
	}
	return &ed25519Signer{keyID: keyID, priv: priv}, nil
}

// NewEd25519SignerFromSeed builds a Signer from a 32-byte Ed25519 seed.
func NewEd25519SignerFromSeed(keyID string, seed []byte) (Signer, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("helpers: ed25519 seed must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	return NewEd25519Signer(keyID, ed25519.NewKeyFromSeed(seed))
}

func (s *ed25519Signer) KeyID() string     { return s.keyID }
func (s *ed25519Signer) Algorithm() string { return AlgEd25519 }

func (s *ed25519Signer) Sign(_ context.Context, base []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, base), nil
}

// SignOptions tune SignRequest and AppendSignature. Created/Expires are injected
// (L1 reads no clock) as unix-seconds; the verifier enforces the window against
// its own clock. The window must be positive and at most MaxSignatureLifetime,
// or signing fails with ErrSignatureLifetime.
//
// SignatureAgent names the signer's key directory. It is required: the signature
// covers its own Signature-Agent member, <label>="<value>", which names the
// directory a verifier resolves the keyid in. Two values are accepted, and both
// are written as the well-known URL, the form WG-01 signers send:
//
//   - the well-known URL, such as
//     "https://agent.example/.well-known/http-message-signatures-directory",
//     written as given;
//   - the bare origin, such as "https://agent.example", completed to that URL.
//
// A value whose scheme and authority are not an https origin fails with
// ErrSignatureAgentNotOrigin, an origin followed by another path, a query or a
// fragment with ErrSignatureAgentNotKeyDirectory, and an empty one with
// ErrSignatureAgentRequired.
//
// Label is the signature's label, which is also the key of its Signature-Agent
// member. Empty means "sig1" for SignRequest and, for AppendSignature, the first
// "sigN" no signature or member on the request uses. A label that is not a
// structured-field key, or one already in use, fails with ErrSignatureLabel.
//
// Nonce, when set, is emitted as the RFC 9421 nonce parameter. Ed25519 is
// deterministic and created/expires have one-second resolution, so two identical
// requests signed in the same second produce the same signature and the second
// one is refused as a replay. A fresh nonce per signature makes each signature
// unique. The helpers read no RNG: a caller that needs unique signatures supplies
// the nonce (the signing transport supplies 64 random bytes). Empty emits no
// nonce. A non-empty nonce must use only base64url characters (A-Z a-z 0-9 - _),
// or signing fails with ErrInvalidNonce.
//
// CoverPrevious is read by AppendSignature only. It makes the new signature cover
// the last signature already on the request, if there is one, as WG-01 §5.2.2 permits a party that
// forwards a request unchanged: every component that signature lists, its
// Signature member and its Signature-Input member. Leave it false when the
// request was changed in any component the earlier signature covers. FORA's
// Broker never sets it: it originates or re-packages every request it sends.
type SignOptions struct {
	Created        int64
	Expires        int64
	Nonce          string
	SignatureAgent string
	Label          string
	CoverPrevious  bool
}

// SignRequest signs req as a FORA RPC under the Web Bot Auth profile and mutates
// it in place. It sets Content-Digest over body, binds the Authorization header
// (even when empty, so a later token injection is detected), sets Signature-Agent
// to the one-member dictionary <label>="<key directory URL>", builds the RFC 9421 signature
// base over @method, @target-uri, content-digest, authorization and that member
// (plus x-entitlement-token when the request carries it), asks the Signer to sign
// it, and writes the Signature-Input and Signature headers, replacing any already
// there. body must be the exact bytes that will be transmitted.
func SignRequest(ctx context.Context, req *http.Request, body []byte, signer Signer, opts SignOptions) error {
	if signer == nil {
		return fmt.Errorf("helpers: nil signer")
	}
	label := opts.Label
	if label == "" {
		label = "sig1"
	}
	opts, err := checkSignOptions(opts, label)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Digest", ContentDigest(body))
	bindAuthorization(req)
	req.Header.Set(SignatureAgentHeader, signatureAgentMember(label, opts.SignatureAgent))
	params := requestSigParams(req, label, signer, opts)
	return signWithParams(ctx, req, params, signer, sigWriteSet)
}

// AppendSignature adds a signature to req WITHOUT disturbing any signature
// already on it. It preserves an existing Content-Digest (only setting it when
// missing), binds Authorization, appends the new signature's member to the
// Signature-Agent dictionary, and appends to Signature-Input and Signature. The
// new signature covers its own request components and its own member, and, only
// when opts.CoverPrevious is set, the last earlier signature (see SignOptions).
// Appending to a request with no signature produces the same headers as
// SignRequest with the same label.
//
// A request whose Signature-Agent is not a dictionary, such as an agent's legacy
// String form, fails with ErrSignatureAgentForm: a String cannot take a second
// member, and rewriting it would break the earlier signature.
func AppendSignature(ctx context.Context, req *http.Request, body []byte, signer Signer, opts SignOptions) error {
	if signer == nil {
		return fmt.Errorf("helpers: nil signer")
	}
	if opts.Label == "" {
		opts.Label = nextFreeLabel(req.Header)
	}
	opts, err := checkSignOptions(opts, opts.Label)
	if err != nil {
		return err
	}
	label := opts.Label
	if usedLabels(req.Header)[label] {
		return fmt.Errorf("%w: %q is already in use on the request", ErrSignatureLabel, label)
	}
	if _, err := signatureAgentDictionary(req.Header); err != nil {
		return err
	}
	prev, hasPrev, err := signatureToCover(req.Header, opts.CoverPrevious)
	if err != nil {
		return fmt.Errorf("helpers: cover previous signature: %w", err)
	}
	if req.Header.Get("Content-Digest") == "" {
		req.Header.Set("Content-Digest", ContentDigest(body))
	}
	bindAuthorization(req)
	addSignatureAgentMember(req.Header, signatureAgentMember(label, opts.SignatureAgent))
	params := requestSigParams(req, label, signer, opts)
	if hasPrev {
		params.Covered = coverEarlier(params.Covered, prev)
	}
	return signWithParams(ctx, req, params, signer, sigWriteAppend)
}

// signatureToCover returns the last signature the request carries when cover is set
// (SignOptions.CoverPrevious), and false when cover is not set or the request
// carries none.
func signatureToCover(h http.Header, cover bool) (sigParams, bool, error) {
	if !cover || joinedHeader(h, "Signature-Input") == "" {
		return sigParams{}, false, nil
	}
	all, _, err := parseAllSignatures(h)
	if err != nil {
		return sigParams{}, false, err
	}
	return all[len(all)-1], true, nil
}

// addSignatureAgentMember appends a rendered member beside the members the request
// already carries.
func addSignatureAgentMember(h http.Header, member string) {
	if existing := joinedHeader(h, SignatureAgentHeader); existing != "" {
		member = existing + ", " + member
	}
	h.Set(SignatureAgentHeader, member)
}

// signableLifetime reports whether a signer may stamp the window from created to
// expires: it is positive and at most MaxSignatureLifetime.
func signableLifetime(created, expires int64) bool {
	life := expires - created
	return life > 0 && life <= int64(MaxSignatureLifetime.Seconds())
}

// checkSignOptions refuses what no conformant signature can carry: a missing
// Signature-Agent or one that names no key directory, an unusable label, or a
// window that is not positive or longer than MaxSignatureLifetime. It returns the
// options the signature is made with, SignatureAgent completed to the well-known
// key directory URL (checkSignatureAgent).
func checkSignOptions(opts SignOptions, label string) (SignOptions, error) {
	agent, err := checkSignatureAgent(opts.SignatureAgent)
	if err != nil {
		return opts, err
	}
	if !validLabel(label) {
		return opts, fmt.Errorf("%w: %q", ErrSignatureLabel, label)
	}
	if opts.Created <= 0 || !signableLifetime(opts.Created, opts.Expires) {
		return opts, fmt.Errorf("%w: created=%d expires=%d", ErrSignatureLifetime, opts.Created, opts.Expires)
	}
	opts.SignatureAgent = agent
	return opts, nil
}

// checkSignatureAgent refuses a signer's Signature-Agent value that is empty or
// that a verifier would not read as a key directory (wbadir.ReadKeyDirectory), and
// returns the value the signer writes: the well-known key directory URL, a bare
// origin completed to it. No signing path writes the bare origin, which a Web Bot
// Auth -01 verifier outside FORA would fetch as the key set itself.
func checkSignatureAgent(value string) (string, error) {
	if value == "" {
		return "", ErrSignatureAgentRequired
	}
	origin, err := wbadir.ReadKeyDirectory(value)
	if err != nil {
		return "", err
	}
	return keyDirectoryURL(origin), nil
}

// requestSigParams assembles the parameters of a FORA RPC signature labelled
// label: the covered set coveredFor gives, the signer's keyid and alg, the window,
// the nonce and the Web Bot Auth tag.
func requestSigParams(req *http.Request, label string, signer Signer, opts SignOptions) sigParams {
	return sigParams{
		Label:   label,
		Covered: coveredFor(req, label),
		KeyID:   signer.KeyID(),
		Alg:     signer.Algorithm(),
		Created: opts.Created,
		Expires: opts.Expires,
		Nonce:   opts.Nonce,
		Tag:     WBATag,
	}
}

// bindAuthorization ensures the Authorization header is present so the signature
// commits to its value (empty string included) and a later injection cannot
// piggy-back the same signature.
func bindAuthorization(req *http.Request) {
	if req.Header.Get("Authorization") == "" {
		req.Header.Set("Authorization", "")
	}
}

// sigWriteMode selects whether signWithParams replaces or appends the emitted
// Signature-Input / Signature headers.
type sigWriteMode int

const (
	sigWriteSet sigWriteMode = iota
	sigWriteAppend
)

// ErrInvalidNonce is returned when SignOptions.Nonce has a character outside the
// base64url alphabet. The Go, Python and TypeScript SDKs apply the same rule, so
// a nonce that one SDK accepts is written as the same bytes by all three.
var ErrInvalidNonce = errors.New("helpers: nonce must use only base64url characters")

// isBase64URL reports whether s holds only the unpadded base64url alphabet, the
// alphabet of a signature nonce. An empty s does.
func isBase64URL(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// signWithParams builds the signature base for params, signs it via signer, and
// writes the Signature-Input / Signature headers per mode. Shared by SignRequest
// and AppendSignature so base construction and header emission live in one place.
func signWithParams(ctx context.Context, req *http.Request, params sigParams, signer Signer, mode sigWriteMode) error {
	if !isBase64URL(params.Nonce) {
		return ErrInvalidNonce
	}
	base, err := buildSignatureBase(req, params)
	if err != nil {
		return err
	}
	sig, err := signer.Sign(ctx, []byte(base))
	if err != nil {
		return fmt.Errorf("helpers: signer.Sign: %w", err)
	}
	input := params.Label + "=" + signatureInputInner(params)
	value := signatureValueMember(params.Label, sig)
	if mode == sigWriteAppend {
		if existing := joinedHeader(req.Header, "Signature-Input"); existing != "" {
			input = existing + ", " + input
		}
		if existing := joinedHeader(req.Header, "Signature"); existing != "" {
			value = existing + ", " + value
		}
	}
	req.Header.Set("Signature-Input", input)
	req.Header.Set("Signature", value)
	return nil
}

// signatureValueMember is the Signature dictionary member of label: its signature as
// an RFC 8941 Byte Sequence.
func signatureValueMember(label string, sig []byte) string {
	return label + "=:" + base64.StdEncoding.EncodeToString(sig) + ":"
}

// joinedHeader is every field line under name joined with ", " and trimmed, the
// value RFC 9421 §2.1 reads for a header. Appending to the first line alone would
// drop the others from the rewritten header.
func joinedHeader(h http.Header, name string) string {
	return strings.TrimSpace(strings.Join(h.Values(name), ", "))
}
