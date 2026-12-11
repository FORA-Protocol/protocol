package connect

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"net/http"
	"time"

	connectrpc "connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/peerleg"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/trust"
	"github.com/FORA-Protocol/protocol/sdk/go/resolvers"
)

// clientConfig is the resolved set of injected holders a Client is built from.
// Everything is INJECTED — signer, offer KeyResolver, HTTP client, request-id
// source, extra interceptors — and the SDK owns none of it as
// state (reference-implementation ADR-020 §3).
type clientConfig struct {
	signer        helpers.Signer
	httpClient    *http.Client
	offerExchange string
	offerKey      ed25519.PublicKey
	offerResolver helpers.KeyResolver
	requestID     core.RequestIDFunc
	extra         []connectrpc.Interceptor

	requester      *forav1.Requester
	agentKey       ed25519.PublicKey
	proofWindow    core.Window
	signWindow     core.Window
	signatureAgent string
	endpoints      EndpointResolver
	requirements   RegistrationRequirementsReader
	guardedBase    *http.Transport
	peerTransport  http.RoundTripper
	rootCAs        *x509.CertPool
	fetchTimeout   time.Duration
	fetchMaxByte   int64
	// strictDecoding refuses an answer with an unknown field or a broken rule
	// (WithStrictDecoding).
	strictDecoding bool
}

// ClientOption configures a Client. Options are the ONLY way to inject the
// signer, keys and HTTP client — the SDK has no ambient defaults for
// custody-bearing holders. No option turns a check off.
type ClientOption func(*clientConfig)

// WithSigner injects the RFC 9421 request Signer (custody stays with the app — the
// SDK never sees the private key). Without it the client sends unsigned requests,
// which a verifying server rejects.
func WithSigner(s helpers.Signer) ClientOption {
	return func(c *clientConfig) { c.signer = s }
}

// WithOfferKey injects ONE Exchange's offer-verifying Ed25519 public key: pub
// verifies an offer whose exchange is exactly exchange, and an offer naming any
// other Exchange has no key and is rejected. A client that buys from several
// Exchanges uses WithKeyResolver. Without either option the client cannot verify
// offers, so every offer is rejected as unverifiable. The key is copied.
func WithOfferKey(exchange string, pub ed25519.PublicKey) ClientOption {
	return func(c *clientConfig) {
		c.offerExchange = exchange
		c.offerKey = append(ed25519.PublicKey(nil), pub...)
	}
}

// WithKeyResolver injects a custom offer-key resolver (a private registry, a proxy,
// a preloaded set) for the client's offer Verifier. It is the same KeyResolver
// interface the server verify face resolves request-signing keys through
// (connectserver.WithKeyResolver) — one interface for both faces. Overrides
// WithOfferKey.
func WithKeyResolver(r helpers.KeyResolver) ClientOption {
	return func(c *clientConfig) { c.offerResolver = r }
}

// WithHTTPClient injects a custom *http.Client (proxy, mTLS, pooling) for the home
// leg, which NewIdentifiedBrokerClient also reads the Broker's identity directory over.
// The SDK composes its signing RoundTripper onto the client's transport, so a custom
// transport is preserved as the base, used as given and the caller's
// responsibility (AGENTS.md, "SDK code"), under the https check every signing leg
// keeps: a home address that is not https is refused with scheme_refused before
// anything is sent. The address itself is the operator's, so no address guard applies.
// A client with no Transport of its own gets a
// fresh one with no proxy, trusting WithRootCAs's pool when one is set.
func WithHTTPClient(h *http.Client) ClientOption {
	return func(c *clientConfig) { c.httpClient = h }
}

// WithRequestIDFunc overrides the client request-id source (e.g. to reuse a trace
// id).
func WithRequestIDFunc(fn core.RequestIDFunc) ClientOption {
	return func(c *clientConfig) { c.requestID = fn }
}

// WithInterceptors appends application interceptors (tracing, metrics) to the client
// SDK stack. They run inside the answer recorder and the request-id interceptor, and
// OUTSIDE strict decoding and validation: what an interceptor does to a request is
// validated before it is signed, so it cannot put a message on the wire that the
// contract refuses.
//
// An interceptor that calls next more than once retries the call. A failed call's
// CallError then describes the last request the call sent, Status, Header and Code
// included, so a retrying interceptor returns that attempt's error and sends its
// attempts one at a time.
func WithInterceptors(is ...connectrpc.Interceptor) ClientOption {
	return func(c *clientConfig) { c.extra = append(c.extra, is...) }
}

// WithRequester injects the agent's own identity. A query and a purchase must
// name a requester — the field is required, and a request without one is refused
// — so the client stamps it on every query that names none and on every purchase,
// where the detached offer acceptance also binds it.
//
// It is the client's default: a call may name its own requester in its place
// (WithCallRequester), to carry a fresh Requester.delegation, and the client checks
// that one as it checks this one. Either way the requester names the identity the
// injected Signer fixes for the transport signature, so its domain must name the
// signer's own directory host. A verifying Broker refuses a requester whose domain
// does not, and the Broker client refuses it before it sends a purchase; a direct
// purchase checks only that the domain is set.
//
// The message is cloned here, so a later mutation by the caller cannot reach a
// request already in flight.
func WithRequester(r *forav1.Requester) ClientOption {
	return func(c *clientConfig) { c.requester = proto.CloneOf(r) }
}

// WithAgentKey injects the PUBLIC half of the key WithSigner signs with. A
// delivery fetch presents it in a header, and a Signer cannot yield it — custody
// keeps the private half, so the public half has to be supplied alongside.
// Without it the client can buy but cannot fetch what it bought.
//
// There is deliberately no option for a SEPARATE acceptance key. The client signs
// requests, acceptances and delivery-fetch proofs with the one Signer WithSigner
// injects, so the key a delivery URL is bound to is always the key the fetch
// proves possession of. An Exchange verifies an acceptance against the Ed25519
// keys currently valid in the directory requester.domain names, never against a
// Broker's key: on a purchase a Broker relays, the request signer is the Broker,
// and the delivery URL is bound to the key the acceptances verify under.
// The key is COPIED for the same reason WithRequester clones: the caller keeps
// the slice it passed, and a later append or overwrite there would otherwise
// change which key every subsequent fetch presents.
func WithAgentKey(pub ed25519.PublicKey) ClientOption {
	return func(c *clientConfig) {
		if pub == nil {
			c.agentKey = nil
			return
		}
		c.agentKey = append(ed25519.PublicKey(nil), pub...)
	}
}

// WithProofWindow overrides the freshness window stamped on a delivery-fetch
// proof. The default is 30 seconds from the wall clock.
//
// Deliberately NOT the signed URL's own expiry, which can be hours: the proof
// covers only the method and the URL, so anyone who observes the request can
// repeat it until the window closes.
func WithProofWindow(w core.Window) ClientOption {
	return func(c *clientConfig) { c.proofWindow = w }
}

// WithSignWindow overrides the freshness window stamped on every outbound RFC
// 9421 REQUEST signature — the home Exchange, the Broker, and the leg that routes
// to the Exchange an offer named. The default is five minutes from the wall clock.
//
// A deployment with a shorter freshness policy sets its own TTL, and through this
// option the value it already reads from configuration keeps meaning something.
// The window is not needed for uniqueness: every request signature carries a
// fresh RFC 9421 nonce, so two identical requests inside one second still sign to
// different bytes and a peer that screens replays on (key id, signature) accepts
// both.
//
// Distinct from WithProofWindow, which stamps a delivery-fetch proof rather than a
// request signature. Both take a core.Window; neither substitutes for the other.
func WithSignWindow(w core.Window) ClientOption {
	return func(c *clientConfig) { c.signWindow = w }
}

// WithSignatureAgent names the key directory this client signs as: its origin,
// such as "https://agent.example", or its well-known URL,
// "https://agent.example/.well-known/http-message-signatures-directory" — the
// place a peer fetches to find the key that signed the request. Every outbound
// RFC 9421 request signature, and every delivery-fetch proof, carries the
// well-known URL as its own Signature-Agent dictionary member, covered by the
// signature: the helpers complete an origin to it (WG-01). The host is the
// identity a Broker matches requester.domain against.
//
// It is required to sign. A client with no directory refuses every signed call
// locally, as a malformed call (helpers.ErrSignatureAgentRequired), before
// anything is sent, and a value that names no key directory is refused the same
// way (helpers.ErrSignatureAgentNotOrigin, helpers.ErrSignatureAgentNotKeyDirectory).
//
// One value per client, because one client speaks for one agent: a call may name its
// own requester (WithCallRequester), and it still signs with the client's signer
// under this directory. An application signing as several agents builds a client per
// agent, or composes core.NewSigningTransport with core.WithSignerSource.
func WithSignatureAgent(dir string) ClientOption {
	return func(c *clientConfig) { c.signatureAgent = dir }
}

// WithContentTimeout bounds one delivery fetch, proof minting included. The
// default is resolvers.DefaultContentTimeout.
//
// A delivery host is named by another party, so the bound is not optional — this
// option moves it, it does not remove it. A value <= 0 keeps the default.
func WithContentTimeout(d time.Duration) ClientOption {
	return func(c *clientConfig) { c.fetchTimeout = d }
}

// WithMaxContentBytes caps one fetched body. The default is
// resolvers.DefaultMaxContentBytes.
//
// Worth setting when the application carries its own per-item budget: a cap here
// that disagrees with the one the caller accounts against makes that accounting
// wrong, and an over-cap body is reported as CallTooLarge rather than truncated.
// A value <= 0 keeps the default.
//
// The two bounds are separate scalars rather than one options struct because
// ContentFetchOptions also carries the base transport, which arrives through
// WithGuardedBaseTransport — a second way to set it would be a field that had to
// be silently ignored.
func WithMaxContentBytes(n int64) ClientOption {
	return func(c *clientConfig) { c.fetchMaxByte = n }
}

// WithEndpointResolver injects the resolver that turns an offer's exchange domain
// into the origin that Exchange advertises for itself. It defaults to the
// SSRF-guarded well-known resolver.
//
// There is deliberately no option to supply an endpoint directly. A usage report
// must reach the Exchange that issued the offer, and that address comes from the
// Exchange's own manifest — never from configuration. Leaving no configuration
// slot for it is what makes that structural rather than a convention.
func WithEndpointResolver(r EndpointResolver) ClientOption {
	return func(c *clientConfig) { c.endpoints = r }
}

// WithRegistrationRequirements injects the reader that reports what one Exchange
// asks of a registration — the terms revision submitting one accepts, and the
// schema its registration_data must match. It defaults to the SSRF-guarded
// well-known reader.
//
// The reader it takes holds no document cache, and that is the point rather than
// an implementation detail: the contract requires a registering client to read the
// terms digest from a FRESHLY fetched manifest, so an implementation that serves
// this from a cache breaks the rule the field exists to record. There is
// deliberately no option to supply a digest or a schema directly — a caller that
// wants to manage its own requirements sets RegisterRequest.terms_digest, which
// suppresses the read and says so on the message the signature covers.
func WithRegistrationRequirements(r RegistrationRequirementsReader) ClientOption {
	return func(c *clientConfig) { c.requirements = r }
}

// WithGuardedBaseTransport carries the caller's own transport settings — a tuned
// connection pool, client certificates via TLSClientConfig — UNDERNEATH the SSRF
// guard on the legs that dial an address another party named: the content fetch, the
// RPCs that route to the Exchange an offer identified, and an EntitlementClient's
// calls and a Renewer's fora.json read, at a host a publisher named.
//
// The base sits under the guard, so the dial-time address pin and the https-only
// scheme check apply over it. That is the difference from WithPeerTransport, which
// supplies the caller's own transport in place of the guarded one; when both are
// set, WithPeerTransport wins and this base is unused on those legs.
//
// Two settings are dropped rather than carried. A proxy would tunnel the dial past
// the address check, and the SDK honours none. A custom TLS
// dialer would also take the dial past it: net/http prefers a transport's own TLS
// dialer over the pinned one on https, so honouring it would take every signed
// call around the address check. TLS itself is configured through
// TLSClientConfig, which is kept; WithRootCAs, when set, replaces its root set.
//
// The home Exchange and the Broker are operator-configured origins and are
// trusted as far as that configuration is, so they dial through WithHTTPClient's
// transport instead.
func WithGuardedBaseTransport(base *http.Transport) ClientOption {
	return func(c *clientConfig) { c.guardedBase = base }
}

// WithPeerTransport supplies the caller's own round-tripper for the legs that dial an
// address another party named (the content fetch, the RPCs that route to the Exchange
// an offer identified, and an EntitlementClient's calls and a Renewer's fora.json
// read), IN PLACE of the guarded transport the client builds. WithGuardedBaseTransport
// and WithRootCAs are then unused on those legs.
// Nil keeps the guarded default. A nil pointer in the interface, such as a nil
// *http.Transport, is not nil: it is used as given, as http.Client uses one.
//
// The transport is used as given and is the caller's responsibility; the https check
// stays above it (AGENTS.md, "SDK code"), so a URL that is not https is refused with
// scheme_refused before the transport sees it. The redirect refusal and the call
// deadline of those legs apply as well.
func WithPeerTransport(rt http.RoundTripper) ClientOption {
	return func(c *clientConfig) { c.peerTransport = rt }
}

// contentFetchOptions configures the delivery leg from the client's options: the
// caller's WithPeerTransport, or the guarded transport over WithGuardedBaseTransport's
// base with WithRootCAs's pool, the fetch bounds, and the same request-id mint the RPC legs read, so WithRequestIDFunc
// reaches all three. Without the mint the delivery fetch is the one leg with no id,
// and an edge that mints its own logs a refusal under a value nothing here can join
// it to.
func contentFetchOptions(cfg clientConfig) resolvers.ContentFetchOptions {
	return resolvers.ContentFetchOptions{
		BaseTransport: cfg.guardedBase,
		Transport:     cfg.peerTransport,
		RootCAs:       cfg.rootCAs,
		Timeout:       cfg.fetchTimeout,
		MaxBytes:      cfg.fetchMaxByte,
		RequestID:     requestIDMint(cfg.requestID),
	}
}

// WithRootCAs makes pool the only set of roots a peer's certificate chain is
// verified against, in place of the system pool, on every leg a client builds
// itself: the home leg of NewClient, NewBrokerClient, NewCatalogClient and
// NewAdminClient, and NewIdentifiedBrokerClient's read of the identity directory on
// that leg, when WithHTTPClient supplied no transport of its own, the exchange
// client's offer-derived leg, delivery fetch, and default endpoint resolver and
// registration-requirements reader, and an EntitlementClient's calls and a Renewer's
// fora.json read. A client, resolver, reader or
// WithPeerTransport transport the caller supplies is the caller's own and keeps its
// trust. Over
// WithGuardedBaseTransport, pool replaces only the base's root set.
//
// Without it the system pool applies. Neither way does the SDK read an environment
// variable or honour a proxy variable; Go's system pool itself consults its standard
// variables (SSL_CERT_FILE, SSL_CERT_DIR) on Unix systems other than macOS.
func WithRootCAs(pool *x509.CertPool) ClientOption {
	return func(c *clientConfig) { c.rootCAs = pool }
}

// resolveOfferResolver returns the KeyResolver the offer Verifier uses. A custom
// resolver (WithKeyResolver) wins; otherwise WithOfferKey's key answers for its one
// Exchange; if neither is set the resolver is empty, so every offer is rejected.
func (c clientConfig) resolveOfferResolver() helpers.KeyResolver {
	if c.offerResolver != nil {
		return c.offerResolver
	}
	if len(c.offerKey) != 0 {
		return exchangeKeyResolver{exchange: c.offerExchange, pub: c.offerKey}
	}
	return emptyResolver{}
}

// exchangeKeyResolver backs WithOfferKey: one Exchange's key, and no other's.
type exchangeKeyResolver struct {
	exchange string
	pub      ed25519.PublicKey
}

func (r exchangeKeyResolver) Resolve(_ context.Context, exchange string) (ed25519.PublicKey, error) {
	if exchange != r.exchange {
		return nil, helpers.ErrUnknownKey
	}
	return r.pub, nil
}

// emptyResolver resolves nothing — every lookup is an unknown key. It backs the
// client built with no offer key, so an unverifiable offer is fail-closed rejected.
type emptyResolver struct{}

func (emptyResolver) Resolve(_ context.Context, keyID string) (ed25519.PublicKey, error) {
	return nil, helpers.ErrUnknownKey
}

// homeTransport is the base of the home leg every client builds: WithHTTPClient's
// transport, or, when it supplies none, a fresh transport with no proxy that
// trusts WithRootCAs's pool when one is set.
func (c clientConfig) homeTransport() http.RoundTripper {
	if c.httpClient.Transport != nil {
		return c.httpClient.Transport
	}
	return trust.Leg(nil, c.rootCAs, nil)
}

// peerRoundTripper is the base of the offer-derived leg: the caller's
// WithPeerTransport under the https-only check, or else the SSRF guard over
// WithGuardedBaseTransport's base, or a fresh one, with no proxy and WithRootCAs's
// pool as its roots when one is set. It is peerleg.New over the same three options
// contentFetchOptions hands the delivery leg, so both legs follow one rule.
func (c clientConfig) peerRoundTripper() http.RoundTripper {
	return peerleg.New(c.peerTransport, c.guardedBase, c.rootCAs, resolvers.NewGuardedTransport)
}

// peerReadOptions configures a document read the client makes on the offer-derived
// leg: over rt, that leg's base (peerRoundTripper), and bounded as a call on the leg is
// (peerTimeout), with no cookie jar. The read still requires https and follows no
// redirect where the document's rules say so.
func (c clientConfig) peerReadOptions(rt http.RoundTripper) resolvers.ReadOptions {
	return resolvers.ReadOptions{Client: &http.Client{Transport: rt, Timeout: c.peerTimeout()}}
}

// homeReadClient is the client a document read on the home leg goes over: a copy of
// WithHTTPClient's client, its Timeout and cookie jar included, over homeTransport. The
// read still requires https and follows no redirect where the document's rules say so.
func (c clientConfig) homeReadClient() *http.Client {
	home := *c.httpClient
	home.Transport = c.homeTransport()
	return &home
}

// peerTimeout bounds one request on the offer-derived leg: WithHTTPClient's Timeout
// when it sets one, else DefaultCallTimeout.
func (c clientConfig) peerTimeout() time.Duration {
	if c.httpClient.Timeout > 0 {
		return c.httpClient.Timeout
	}
	return DefaultCallTimeout
}

// resolveEndpointResolver returns the resolver an offer-derived call routes
// through: the injected one, or the SSRF-guarded well-known resolver. The
// endpoint is always read from the Exchange's own manifest — there is no
// configuration path to it.
func (c clientConfig) resolveEndpointResolver() EndpointResolver {
	if c.endpoints != nil {
		return c.endpoints
	}
	return resolvers.NewWellKnownEndpointResolver(resolvers.WellKnownOptions{RootCAs: c.rootCAs})
}

// resolveRequirementsReader returns the injected registration-requirements reader
// or the guarded default, mirroring the endpoint resolver above.
//
// Defaulted rather than required because a registration that leaves terms_digest
// unset needs one to be conformant at all, and a client that silently sent no
// digest would earn a refusal the caller could not diagnose from this side.
func (c clientConfig) resolveRequirementsReader() RegistrationRequirementsReader {
	if c.requirements != nil {
		return c.requirements
	}
	return resolvers.NewWellKnownRequirementsReader(resolvers.WellKnownOptions{RootCAs: c.rootCAs})
}
