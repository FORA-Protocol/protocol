# Python SDK changelog

What each release of the Python SDK breaks in its public API (the `fora_sdk`
package, published as `fora-protocol-sdk`), for that release's reviewers. Every other
change to it is in [`proto/CHANGELOG.md`](../../proto/CHANGELOG.md), as one entry for
all the SDKs it touches.

Within a major version the public API only grows: the Python API gate
(`scripts/gates/gate-api-python.sh`) runs griffe against the last release, and a
breakage it reports fails, such as a removed object or a parameter added as required,
unless the unreleased section below names it, as the code span the gate prints
(`fora_sdk.module.name`), under a `### Breaking` heading. griffe compares no annotation
with another, so a changed type alone is not caught; a removed return annotation is. To
rename a function without a break, keep the old name as a deprecated alias that calls
the new one, warns with `warnings.warn(..., DeprecationWarning, stacklevel=2)` and says
so in its docstring, and remove it in the next major version. A major release is not
compared; list what it breaks the same way.
[ADR-004](../../docs/architecture/adr-004-sdk-api-gates.md) records the rule.

## Unreleased

### Breaking

- `fora_sdk.wire.manifest_version_refusal` returns a `fora_sdk.RefusalError` with the token
  `unsupported_manifest_version`, or `None`, in place of a message: read `str(refusal)`.
- `fora_sdk.directory_signature.sign_directory_response` takes the signature window as one `DirectoryResponseWindow`,
  in place of the `created` and `expires` arguments: pass
  `DirectoryResponseWindow(created, expires)`.
- Request signing takes the request, the key and the options apart:
  `fora_sdk.httpsig.sign_request` and `fora_sdk.httpsig.append_signature` take an
  `HttpRequest`, `signer_seed=`, `keyid=` and `options=SignOptions(...)`. The
  authorization, and for an append the earlier signature headers, are read from the
  request's headers; the `prev_*` arguments are gone.
- The verifiers take an `HttpRequest`: `fora_sdk.httpsig.verify_request` reads every
  covered header from it, and so do `fora_sdk.server_verify.verify_request_server` and
  `fora_sdk.server_verify.verify_multisig_request_server`.
- `fora_sdk.pop.sign_agent_binding` takes `signer_seed=` and `options=PoPOptions(...)`.
- `fora_sdk.signing_transport.SigningTransport.__init__` takes a
  `SigningTransportOptions`, and `fora_sdk.resolvers.wba.WBAKeyResolver.__init__` a
  `WBAKeyResolverOptions`.
- `fora_sdk.client.errors.CallError.__init__` takes the answer's status, reason, detail,
  message, code and headers as one `CallErrorFields`; the attributes are unchanged.
- `fora_sdk.OutboundRequest` and `fora_sdk.signing_transport.OutboundRequest` are named
  `HttpRequest`, the one request type; its `headers` default to none.
- `fora_sdk.RULE_RESTRICTION_TOKEN_REGISTERED` and
  `fora_sdk.licenseterm.RULE_RESTRICTION_TOKEN_REGISTERED` are named
  `RULE_RESTRICTION_TOKENS_REGISTERED`; the value is unchanged.
- `fora_sdk.music.Contributor` is a `TypedDict` class, as is `Publisher`.
- `fora_sdk.resolvers.documents.read_license_document` names its parameter `license_`.
