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
  `NewGuardedClientFromEnv`, with `pool` as its only roots.

### Changed

- No transport the SDK builds takes a proxy from the environment. The fallbacks that
  were `http.DefaultTransport` or `http.DefaultClient` (the signing transport's nil
  base, the clients' home leg, `WellKnownKeyResolver`'s default client, and
  `NewGuardedTransport`'s nil base under `SKIP_SSRF`) are now the SDK's own
  transport: `Proxy` is nil, and the dial, connection-pool and timeout values are the
  ones net/http gives `http.DefaultTransport`, written out in the SDK instead of read
  from that global. A change another package makes to `http.DefaultTransport` (an
  `InsecureSkipVerify`, a root set, a proxy) no longer reaches any leg the SDK builds.
  The SDK's guarded default clients and `NewGuardedTransport(nil)`, on both of its
  paths, start from the same transport.
- A `Proxy` set on `ContentFetchOptions.BaseTransport`, on
  `connect.WithGuardedBaseTransport`'s base or on a base passed to
  `NewGuardedTransport` is no longer honoured on any path, `SKIP_SSRF` included.
- `WellKnownKeyResolver`'s default client follows at most five redirects and gives up
  after ten seconds, the bounds the SDK's other default clients apply. It followed
  ten redirects and had no timeout.

### Deprecated

- `conformance/docgo/requestflows`: its page and example are retired. The package
  keeps its v1.2.1 API, and `DiscoverResources` answers every call with
  `CodeUnimplemented`; the next major version removes it.
