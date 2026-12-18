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

- `fora_sdk.wba.signature_agent_member` takes the key directory URL as `key_directory`, where it
  took `origin`: under Web Bot Auth -01 a signer's member names its key directory's well-known URL,
  not its origin. Pass the value by position, or by the new name.
- A signer given an https origin followed by anything but the well-known key directory path
  raises the new `fora_sdk.wba.SignatureAgentNotKeyDirectoryError`, where it raised
  `fora_sdk.wba.SignatureAgentNotOriginError`, and `fora_sdk.httpsig.verify_request` reports such a
  member as `signature_agent_not_key_directory`. Both classes are `SignatureProfileError`s: catch
  that, or the new class.
- `fora_sdk.wba.accept_signature` and `fora_sdk.accept_signature` take no `entitlement`
  argument. The `X-Entitlement-Token` header is not part of the protocol, so the value
  never asks for it: call `accept_signature()`.
- `fora_sdk.client.content.too_large` is removed. Nothing called it: the delivery fetch builds its
  size refusal through the same function the RPC reads use, so no caller loses a behavior.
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

A check a caller could turn off, or a symbol that existed only so a test could, is removed.
Each bullet says what to do instead; the design is
[the SDKs offer no way to relax a check](../../docs/design-history.md).

- `fora_sdk.BeforeSign`, `fora_sdk.client.BeforeSign` and `fora_sdk.client._call.BeforeSign`, and
  the `before_sign` field of `fora_sdk.client._planning.ClientConfig`, are removed. A hook that
  changed a message after the SDK checked it undid the check. Add an unsigned header in your own
  httpx transport, below the signer; send a deliberately bad message through
  `fora_sdk.signing_transport.SigningTransport` over your own client.
- `fora_sdk.RawBody`, `fora_sdk.client.RawBody` and `fora_sdk.client._call.RawBody` are removed,
  and no verb of the clients or of `fora_sdk.sync` takes one. Build the message by hand and send it
  through `fora_sdk.signing_transport.SigningTransport`, then read the answer with
  `fora_sdk.strict.check_strict`.
- `fora_sdk.Validation`, `fora_sdk.client.Validation`, `fora_sdk.client._call.Validation` and the
  `validation` field of `fora_sdk.client._planning.ClientConfig` are removed, and
  `fora_sdk.client._call.validate_request` loses its `validation` parameter. Every client validates
  its requests and the answers it reads, cross-field rules included; a message it refuses is a
  `CallError` of kind `MALFORMED`.
- `fora_sdk.client._planning.ClientConfig.__init__` loses `before_sign` and `validation`, so its
  later parameters move up, and `content_timeout_sec` and `max_content_bytes` default to the
  documented values instead of `None`; `fora_sdk.client._verbs.ClientConfig.before_sign` and
  `fora_sdk.client._verbs.ClientConfig.validation` are removed with them. Pass the fields by
  keyword.
- `fora_sdk.client._planning.ClientConfig` refuses, at construction and when a client is built
  from it, a `None`, non-finite, non-positive or non-numeric `call_timeout_sec`,
  `content_timeout_sec`, `max_content_bytes` or `max_rpc_read_bytes`, and a `max_rpc_read_bytes`
  above 1 MiB. A purchase no longer checks for an unsigned offer (`unsigned_offer`), because no
  verified offer is unsigned.
- `fora_sdk.Mode`, `fora_sdk.core.Mode` and the `mode` parameter of
  `fora_sdk.core.Verifier.__init__` are removed: every offer is verified.
  `fora_sdk.core.RejectedOffer.unsafe` is removed: a `VerifiedOffer` comes only from a
  `Verifier`. Fix the resolver, or discard the offer.
- `fora_sdk.testing` is removed, with the signers of an acceptance that names an empty requester.
  To test that a verifier refuses such an acceptance, sign the canonical bytes the `refused` lists
  of the `acceptance` and `request-acceptance` corpora record.
- `fora_sdk.pop.Ed25519Verify` and the `verify_ed25519` parameter of
  `fora_sdk.pop.verify_agent_binding` are removed. The SDK verifies with `cryptography`.
- `fora_sdk.server_verify.verify_request_server` and
  `fora_sdk.server_verify.verify_multisig_request_server` require `replay_store`, and the first
  loses `replay_ttl_seconds`: the store keeps a nonce until its signature expires. The multisig
  face now runs the same two-phase replay check. A stateless edge supplies an in-memory store.
- `fora_sdk.resolvers.DirectoryFetch`, `fora_sdk.resolvers.create_wba_offer_directory_fetch`,
  `fora_sdk.resolvers.offer_key_cache.DirectoryFetch` and
  `fora_sdk.resolvers.offer_key_cache.create_wba_offer_directory_fetch` are removed, and
  `fora_sdk.resolvers.offer_key_cache.CachedOfferKeyResolver.__init__` takes `http` and `verify`
  in place of `fetch` and `revoked`. The resolver reads the directory itself and screens it
  against that exchange's own revocation list. For static keys use
  `fora_sdk.core.StaticOfferKeyResolver`.
- `fora_sdk.resolvers.wba.Hook` is removed, and `WBAKeyResolver` no longer takes the
  `require_revocation`, `on_poll_armed` and `on_poll_cycle` keyword arguments it took in 1.2.1
  (see `fora_sdk.resolvers.wba.WBAKeyResolver.__init__` above); `WBAKeyResolverOptions` has no
  such fields. A directory with an
  anchored `revocation_url` whose list cannot be read always fails closed with
  `RevocationUnevaluatedError` (token `revocation_unevaluated`); a test observes the poller
  through `after`.
- The `scheme` parameter of `fora_sdk.resolvers.documents.read_manifest`,
  `fora_sdk.resolvers.documents.read_wba_directory`,
  `fora_sdk.resolvers.wellknown.WellKnownEndpointResolver.__init__` and
  `fora_sdk.resolvers.registration_requirements.WellKnownRequirementsReader.__init__` is removed.
  Pass a domain, with its port when it needs one; the URL is always https.

Behavior that changes without a change of signature:

- A signature's lifetime is at most 24 hours, the number of signatures on a request at most 8 when
  the verifier sets no budget (`hop_budget`), and a delivery proof over 24 hours is refused with
  `pop_lifetime`; an option can only tighten.
- Document reads refuse a URL or redirect hop that is not https with `scheme_refused`, stop after
  five hops, and do so on a client you supply as on the SDK's own.
- Every client, the home leg too, refuses a plaintext address (`scheme_refused`, kind
  `UNREACHABLE`), with a supplied httpx client or not. Terminate TLS in front of an internal
  `http://` Exchange or admin listener.
- `fora_sdk.resolvers.PolicyClient` refuses a `max_redirects` above 5.
- `fora_sdk.resolvers.wellknown.WellKnownKeyResolver` dials its configured URL with no address
  guard, over https, and dials a redirect to another host or port through the guard.
- `fora_sdk.resolvers.documents.read_license_document` names its parameter `license_`.
