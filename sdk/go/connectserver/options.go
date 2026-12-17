package connectserver

import (
	"net/http"
	"time"

	connectrpc "connectrpc.com/connect"

	"github.com/FORA-Protocol/protocol/sdk/go/core"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// DefaultMaxRequestBytes caps what a handler will read from one request. Connect
// treats an unset cap as "any size" and decompresses every request, so without one
// a caller can spend the server's memory and CPU at a ratio it chooses: a gzip
// body inflates roughly a thousandfold, and the wire rules do NOT bound that work
// — protovalidate walks every element it is handed and collects every violation
// before any cardinality rule is reported, so an over-cap list is fully traversed
// on its way to being refused. This is the bound that models that cost, which is
// why it lives here and not on the fields.
//
// It bounds the decompressed message but does NOT make decompression free. When a
// body inflates past the cap, Connect drains the rest of the stream to io.Discard
// to report the size it would have been, so the whole thing is inflated before it
// is refused. What keeps that finite is the RAW body bound below, not this one:
// measured, 4 MiB of compressed input inflates to 4.32 GB in ~850ms of CPU on a
// request that is then rejected. Memory stays flat, CPU does not. Lowering this
// constant lowers both, roughly linearly.
//
// 4 MiB is chosen against both ends, measured. A FULL-CARDINALITY push — 256
// entries each carrying the full 32 terms, one restriction per axis, every field
// populated — is 0.81 MiB and validates in ~475ms, so a real catalog batch fits
// with better than fourfold headroom. The most EXPENSIVE conformant shape that
// still fits under this cap is 83 entries of 32 terms, each term carrying one
// restriction per axis with both token lists at their 64-item caps and every token
// a single character: 3.97 MiB and ~1.8s of validation, with one more entry
// exceeding the cap. That is what this constant buys — not a small cost, but a
// bounded one.
//
// Note WHY that shape uses the shortest legal tokens, because it is the part that
// is easy to get backwards. Validation cost tracks the number of ELEMENTS walked,
// while size tracks their length, so under a byte cap the worst case is the
// shape that spends its bytes on count rather than on length. The same 83-entry
// structure with 64-character tokens is 88 MB and never reaches the validator;
// filled to the cap instead, it is 3 entries and ~132ms. Every point between is
// cheaper than the shape above, which is why that one is quoted.
//
// This is a measurement of one shape, not a ceiling over all of them. The
// enumeration that would be needed for a ceiling — 256 entries, 32 terms, 8
// restrictions, 64 tokens per list — leaves out quotas, obligations, scopes and
// attestations, which are equally capped and equally walked; and it reasons only
// about CONFORMANT pushes, while protovalidate collects every violation rather
// than stopping at the first, so a non-conformant one is checked just as
// thoroughly. Raising this cap raises the worst case roughly linearly; there is no
// value past which it stops mattering.
//
// Note what that figure is and is not. It sizes a representative batch, NOT a
// ceiling on a conformant one: the caps in the contract bound how MANY entries,
// terms and attestations a push may carry, never how many bytes. Obligation.detail,
// the License strings and every ResourceAttestation member are length-free, so a
// conformant push can be arbitrarily large and this cap can refuse one. That is the
// intended trade — the bound models the cost of CHECKING a submission, and a
// deployment that must accept larger documents raises it.
//
// Lower it if the deployment does not accept a 256-entry batch; raising it raises
// the worst case roughly linearly. Override per server with WithMaxRequestBytes.
const DefaultMaxRequestBytes = 4 << 20 // 4 MiB

// serverConfig is the resolved set of injected holders the server verify face runs
// over: the request-signing KeyResolver, the ReplayStore, the hop budget, the
// request-id source, and any application interceptors. All are injected — the SDK
// owns no keys and no replay state (reference-implementation ADR-020 §3).
type serverConfig struct {
	resolver        helpers.KeyResolver
	replay          core.ReplayStore
	maxSignatures   int
	maxSignatureAge time.Duration
	requestID       core.RequestIDFunc
	extra           []connectrpc.Interceptor
	requestKeys     RequestKeyResolver
	emitUnpopulated bool
	onReject        func(*http.Request, error)
	maxRequestBytes int64
}

// ServerOption configures the server verify face.
type ServerOption func(*serverConfig)

// WithKeyResolver injects the request-signing KeyResolver the verify face resolves
// each signature's key through — the same interface the client resolves offer keys
// through (connect.WithKeyResolver). Custody and network policy stay with the app.
func WithKeyResolver(r helpers.KeyResolver) ServerOption {
	return func(c *serverConfig) { c.resolver = r }
}

// WithReplayStore injects the nonce-dedup store the verify face calls as part of
// fail-closed verification. It is REQUIRED: every handler constructor panics
// without one. The SDK orchestrates the check and tells the store how long to keep
// each nonce, until its signature expires; the app owns the store and its
// persistence. A deployment with no shared state supplies an in-memory store per
// instance.
func WithReplayStore(s core.ReplayStore) ServerOption {
	return func(c *serverConfig) { c.replay = s }
}

// WithMaxSignatureAge tightens the accepted signature lifetime (expires − created).
// It can only lower helpers.MaxAcceptedSignatureLifetime: 0 (the default), a
// negative value and a value above that ceiling all mean the ceiling. A terminal
// Exchange sets it to its replay-window target (minutes). A longer-lived signature
// is rejected as a verify failure.
func WithMaxSignatureAge(d time.Duration) ServerOption {
	return func(c *serverConfig) { c.maxSignatureAge = d }
}

// WithMaxSignatures injects the hop budget — the maximum number of RFC 9421
// signatures a request may carry, every signature counted, whether or not it
// covers another. An Exchange sets it to the max_intermediary_hops it publishes
// in its manifest. A request carrying more is refused before any signature is
// checked, with CodeResourceExhausted (HTTP 429) and no typed reason, as the
// WellKnownManifest.max_intermediary_hops comment specifies. It is an INJECTED
// value, never an SDK constant: the hop LIMIT is app policy, only the
// reject-reason→connect.Code mapping is SDK mechanics. 0 or a negative value, the
// default, means helpers.DefaultMaxSignatures: the count is never unbounded.
func WithMaxSignatures(n int) ServerOption {
	return func(c *serverConfig) { c.maxSignatures = n }
}

// WithMaxRequestBytes overrides the per-request read cap (default
// DefaultMaxRequestBytes). It bounds TWO distinct quantities, because a caller can
// exhaust the server through either: the decompressed Connect message, refused as
// CodeResourceExhausted, and the raw HTTP body the verify face buffers before it
// can check a signature, refused as a 413. An unsigned caller reaches only the
// second, which is why the body bound cannot wait for authentication.
//
// A non-positive value restores the default rather than disabling the cap: a
// server that reads without a bound is the state this option exists to prevent,
// and no accident should be able to select it.
func WithMaxRequestBytes(n int64) ServerOption {
	return func(c *serverConfig) { c.maxRequestBytes = n }
}

// WithRequestIDFunc overrides the server request-id source stamped outermost on
// every response (including the reject path).
func WithRequestIDFunc(fn core.RequestIDFunc) ServerOption {
	return func(c *serverConfig) { c.requestID = fn }
}

// WithInterceptors appends application interceptors (tracing, metrics) to the
// generated handler's interceptor stack, OUTSIDE the SDK validate interceptor:
// what an interceptor does to a request is validated before the handler sees it.
func WithInterceptors(is ...connectrpc.Interceptor) ServerOption {
	return func(c *serverConfig) { c.extra = append(c.extra, is...) }
}

// RequestKeyResolver chooses, for one request, where the keys that verify its
// signatures come from. r and body are copies of the request as it arrived,
// unverified: use them to choose, and trust nothing in them. A nil answer is no key
// source, so the request is refused.
type RequestKeyResolver func(r *http.Request, body []byte) helpers.KeyResolver

// WithRequestKeyResolver resolves the key source per request, in place of
// WithKeyResolver, for a service whose keys depend on what the request says: an
// Exchange that reads a contributor's key set off the catalog entries a push
// names. Every /fora. request is still verified; the application chooses only
// where the key comes from, and cannot admit a request.
func WithRequestKeyResolver(fn RequestKeyResolver) ServerOption {
	return func(c *serverConfig) { c.requestKeys = fn }
}

// WithOnReject injects an observer the verify face calls when it REJECTS a
// request, before the rejection response is written. It receives the request
// and the rejection error so a consumer can audit-log the outcome, classifying
// it via errors.Is against the exported sentinels (ErrTooManyHops → hop budget,
// ErrReplayed → replay, helpers.ErrBrokenSignatureChain → broken chain, else →
// signature). helpers.RefusalReason reads the reason token of a refusal that
// carries one, such as the rule that refused a Signature-Agent member. The answer
// names that rule neither in its typed reason nor in its message, so log it here. The
// observer is for observation only — it MUST NOT write to the response (the gate owns
// the fail-closed response) and runs on the reject path exclusively (a verified
// request never calls it). Omitting it keeps rejections silent (the pre-existing
// behavior).
func WithOnReject(fn func(*http.Request, error)) ServerOption {
	return func(c *serverConfig) { c.onReject = fn }
}

// resolveServerConfig applies opts. It panics without a replay store: a verifier
// that accepts a signature a second time is not a state the SDK builds, and the
// SDK owns no store of its own to fall back to.
func resolveServerConfig(opts []ServerOption) serverConfig {
	cfg := serverConfig{}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.replay == nil {
		panic("connectserver: a ReplayStore is required (WithReplayStore)")
	}
	if cfg.maxRequestBytes <= 0 {
		cfg.maxRequestBytes = DefaultMaxRequestBytes
	}
	return cfg
}
