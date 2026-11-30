# Python SDK changelog

The changes to the public API of the Python SDK (the `fora_sdk` package,
published as `fora-protocol-sdk`), by release. The protocol's own changes are in
[`proto/CHANGELOG.md`](../../proto/CHANGELOG.md).

Within a major version the public API only grows: the Python API gate
(`scripts/gates/gate-api-python.sh`) runs griffe against the last release, and a
breakage it reports fails, such as a removed object or a parameter added as
required. griffe compares no type annotations, so a changed type alone is not
caught. To rename a function, keep the old name as a deprecated alias that calls
the new one, warns with `warnings.warn(..., DeprecationWarning, stacklevel=2)` and
says so in its docstring, and remove it in the next major version. A major release
is not compared; list what it breaks under a `### Breaking` heading in its section
below. [ADR-004](../../docs/architecture/adr-004-sdk-api-gates.md) records the rule.

## Unreleased

### Added

- `verify=`, an `ssl.SSLContext` whose roots replace certifi's, on every client the SDK
  builds: `guarded_client`, `guarded_async_client`, `ssrf_guard`, `async_ssrf_guard`,
  `read_manifest`, `read_wba_directory`, `read_revocation_list`, `read_license_document`,
  `WellKnownKeyResolver`, `WellKnownEndpointResolver`, `WellKnownRequirementsReader`,
  `create_wba_offer_directory_fetch`, and the `Client`, `BrokerClient`, `CatalogClient` and
  `AdminClient` of `fora_sdk.client` and `fora_sdk.sync`, which apply it to their home leg,
  their guarded leg and their default registration-requirements reader. `WBAKeyResolver`
  takes `http=guarded_client(verify=...)`. `verify=` replaces the roots and never turns
  verification off: a value that is not an `ssl.SSLContext`, `False` included, raises
  `TypeError`, and a context that is not `CERT_REQUIRED` with `check_hostname` on raises
  `ValueError`. Its roots are never read as certifi's bundle: a context with no roots
  refuses every peer at the handshake, and a `capath` context works as given.

- `fora_sdk.RefusalError`, which carries a refusal's reason token from the shared
  vocabulary (`sdk/parity/reasons.json`) in `reason`, and `fora_sdk.reason_of`, which reads
  the token from an exception's `__cause__` chain. The guarded clients' scheme refusal,
  for a request and for every redirect hop, is a `RefusalError` with the reason
  `scheme_refused`, and the deprecated `scheme=` arguments raise their error from it.

### Changed

- No client or transport the SDK builds reads `SSL_CERT_FILE`, `SSL_CERT_DIR` or a proxy
  variable any more. Before, every guarded transport, and so every guarded client, took
  its roots from `SSL_CERT_FILE` or `SSL_CERT_DIR` when one was set, and the well-known key
  resolver's default client took its roots from them too and also used the proxy
  variables. A deployment that set
  `SSL_CERT_FILE` passes `verify=` instead.
- The guarded transports (`ssrf_guard`, `async_ssrf_guard`, and so `guarded_client` and
  `guarded_async_client`) take the address classifier when they are built. Before, they
  looked `blocked_address` up in its module at every dial, so rebinding that module
  attribute turned the guard off for clients already built.

### Deprecated

- The `scheme=` argument of `read_manifest`, `read_wba_directory`,
  `WellKnownEndpointResolver` and `WellKnownRequirementsReader`: omit it. Passing it warns
  `DeprecationWarning` whatever its value, only an empty value or `https`, in any letter
  case, is accepted, and anything else raises, before anything is dialled,
  `DirectoryUnavailableError` from the two readers, and from the two well-known faces the
  error their `allow` list raises:
  `NoEndpointError` and `ExchangeNotPermittedError`, which the client reports as
  `NOT_SENT` rather than retrying. `read_wba_directory` reads it only to build a bare
  host's URL; given a full URL, it reads the URL as given, and still warns that the
  argument was passed.
- The `scheme=` and `port=` arguments of `create_wba_offer_directory_fetch`: omit them.
  Passing either warns `DeprecationWarning` whatever its value. Only an empty value or
  `https`, in any letter case, is accepted for the scheme, and only an empty value or
  `443` for the port; anything else makes every fetch return `None`. The domain an offer
  names carries its own port when it needs one, so a port has nothing left to add. An accepted
  `"443"` is not joined onto the domain, so a domain that names its own port keeps it.
