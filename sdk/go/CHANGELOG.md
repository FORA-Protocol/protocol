# Go SDK changelog

The changes to the public API of the Go module, by release: the SDK under `sdk/go`
and the module's other packages that are written by hand. The protocol's own changes are in
[`proto/CHANGELOG.md`](../../proto/CHANGELOG.md).

Within a major version the module's public API only grows: the Go API gate
(`scripts/gates/gate-api-go.sh`) runs apidiff against the last release, and an
incompatible change it reports fails. To rename a symbol, keep the old name as a
deprecated alias that calls the new one (`// Deprecated: use NewName.`), and remove
it in the next major version, whose module path ends with its major (`/v2`). A
major release is not compared; list what it breaks under a `### Breaking` heading
in its section below.
[ADR-004](../../docs/architecture/adr-004-sdk-api-gates.md) records the rule.

## Unreleased

### Added

- `resolvers.NewGuardedClient` is the guarded client.
- `RootCAs *x509.CertPool` on `resolvers.ReadOptions`, `resolvers.WellKnownOptions`,
  `resolvers.WBAKeyResolverOptions`, `resolvers.WBADirectoryFetcherOptions` and
  `resolvers.ContentFetchOptions`, and `connect.WithRootCAs`: one root pool that
  replaces the system pool on every leg the SDK builds itself. The connect clients
  apply it to their home leg (when `WithHTTPClient` supplies no transport), and the
  exchange client also to its offer-derived leg, delivery fetch, and default
  endpoint resolver and registration-requirements reader. An injected client keeps
  its own trust. A pool that holds no certificate is refused, never read as the
  system pool: the constructors return no error, so every request on that leg fails
  with an error that names the empty pool, before any dial.
- `resolvers.NewGuardedClientWithRootCAs(pool)`: the guarded client of
  `NewGuardedClient`, with `pool` as its only roots.
- `helpers.RefusalError`, which carries a refusal's reason token from the shared vocabulary
  (`sdk/parity/reasons.json`) and wraps the error refused with, and `helpers.ReasonOf`,
  which reads the token from an error chain. The guarded client's scheme check, for a
  request and for a redirect target, and the deprecated scheme options report
  `scheme_refused`; `NewWBADirectoryFetcher`'s deprecated port argument reports
  `port_refused`.

### Changed

- No transport the SDK builds takes a proxy from the environment. The fallbacks that
  were `http.DefaultTransport` or `http.DefaultClient` (the signing transport's nil
  base, the clients' home leg, `WellKnownKeyResolver`'s default client, and
  `NewGuardedTransport`'s nil base) are now the SDK's own
  transport: `Proxy` is nil, and the dial, connection-pool and timeout values are the
  ones net/http gives `http.DefaultTransport`, written out in the SDK instead of read
  from that global. A change another package makes to `http.DefaultTransport` (an
  `InsecureSkipVerify`, a root set, a proxy) no longer reaches any leg the SDK builds.
  The SDK's guarded default clients and `NewGuardedTransport(nil)` start from the same
  transport.
- A `Proxy` set on `ContentFetchOptions.BaseTransport`, on
  `connect.WithGuardedBaseTransport`'s base or on a base passed to
  `NewGuardedTransport` is no longer honoured.
- `WellKnownKeyResolver`'s default client follows at most five redirects and gives up
  after ten seconds, the bounds the SDK's other default clients apply. It followed
  ten redirects and had no timeout.

### Deprecated

- `conformance/docgo/requestflows`: its page and example are retired. The package
  keeps its v1.2.1 API, and `DiscoverResources` answers every call with
  `CodeUnimplemented`; the next major version removes it.
- `resolvers.NewGuardedClientFromEnv`: use `resolvers.NewGuardedClient`; the old name
  returns the same client.
- `resolvers.ReadOptions.Scheme`: leave it empty. Only an empty value or `https`, in any
  letter case, is accepted, and anything else fails the read with
  `ErrDirectoryUnavailable`. `ReadWBADirectory` reads it only to build a bare host's URL;
  given a full URL, it reads the URL as given.
- `resolvers.WellKnownOptions.Scheme`: leave it empty. Only an empty value or `https`, in
  any letter case, is accepted, and anything else fails every resolution before anything
  is dialled:
  `WellKnownEndpointResolver` with `ErrNoEndpoint` and `WellKnownRequirementsReader` with
  `ErrExchangeNotPermitted`, the errors their `Allow` overlay returns, so the connect
  client reports the refusal as `CallNotSent` rather than retrying it.
- The `scheme` and `port` arguments of `resolvers.NewWBADirectoryFetcher`: pass `""` for
  each. Only an empty value or `https`, in any letter case, is accepted for the scheme,
  and only an empty value or `443` for the port; anything else fails every fetch with
  `ErrDirectoryUnavailable`. The domain an offer names carries its own
  port when it needs one, so a port has nothing left to add. An accepted
  `"443"` is not joined onto the domain, so a domain that names its own port keeps it.
