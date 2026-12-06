"""WBAKeyResolver under the Web Bot Auth profile — the Python port of the Go oracle's
sdk/go/resolvers/wbakeyresolver_profile_test.go.

A key directory is fetched with no redirect, must be served as
``application/http-message-signatures-directory+json``, and only the keys that signed
its response are handed out. A member is an https origin and is always fetched over
https, so the origin serves TLS, as a peer on the peer network does. The last case drives a real
two-signature request through ``verify_multisig_request_server`` with this resolver,
each key published only in its own signer's directory.
"""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clocks import ANCHOR, HOUR
from harness.exchange import EXCHANGE_HOST
from harness.origin import NO_CONTENT_TYPE, PlainOrigin, active_jwk, wba_directory
from harness.replay import MemoryReplayStore, vector_headers

from fora_sdk import HttpRequest, SignOptions, WBAKeyResolverOptions
from fora_sdk.httpsig import append_signature, sign_request
from fora_sdk.resolvers import (
    WBA_DIRECTORY_PATH,
    DirectoryUnavailableError,
    KeyExpiredError,
    RedirectRefusedError,
    UnknownKeyError,
    WBAKeyResolver,
)
from fora_sdk.server_verify import MultisigVerdict, verify_multisig_request_server

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.clocks import Clock
    from harness.keys import Keys
    from harness.origin import Origin

_URL = f"https://{EXCHANGE_HOST}/fora.v1.ExchangeService/ExecuteTransaction"
_BODY = b'{"idempotency_key":"idem-1"}'
_CREATED = int(ANCHOR.timestamp())


def _resolver(http: Any, clock: Clock) -> WBAKeyResolver:
    return WBAKeyResolver(WBAKeyResolverOptions(http=http, now=clock.now))


def test_only_keys_that_signed_the_response_are_handed_out(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    signed, unsigned = keys("profile-signed"), keys.unsigned("profile-unsigned")
    origin.directory(wba_directory([active_jwk(signed.x), active_jwk(unsigned.x)]))
    r = _resolver(own_client(origin), clock)

    assert r.resolve(signed.thumbprint, origin.url) is not None
    with pytest.raises(UnknownKeyError):
        r.resolve(unsigned.thumbprint, origin.url)


def test_a_member_origin_and_a_bare_host_are_fetched_over_https(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    # The origin answers only TLS, so each resolve proves the directory was requested
    # over https: the member as written, and a bare host:port prefixed with https.
    key = keys("profile-https")
    origin.directory(wba_directory([active_jwk(key.x)]))
    http = own_client(origin)
    assert _resolver(http, clock).resolve(key.thumbprint, origin.url) is not None
    assert _resolver(http, clock).resolve(key.thumbprint, origin.host) is not None


def test_a_plaintext_directory_is_never_reached(
    origins: Callable[..., Origin], own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    # A directory served only in plaintext is unavailable under its https member, and
    # the resolver offers no option to fetch it over http instead.
    plain = origins(PlainOrigin)
    http = own_client(plain)
    key = keys("profile-plaintext")
    plain.directory(wba_directory([active_jwk(key.x)]))
    with pytest.raises(DirectoryUnavailableError):
        _resolver(http, clock).resolve(key.thumbprint, f"https://{plain.host}")
    with pytest.raises(DirectoryUnavailableError):
        _resolver(http, clock).resolve(key.thumbprint, plain.host)
    plaintext: dict[str, Any] = {"scheme": "http"}
    with pytest.raises(TypeError):
        WBAKeyResolverOptions(http=http, **plaintext)


@pytest.mark.parametrize("served", ["application/jwk-set+json", "application/json", None])
def test_a_directory_served_under_another_media_type_is_unavailable(
    origin: Origin,
    own_client: Callable[..., Any],
    keys: Keys,
    clock: Clock,
    served: str | None,
) -> None:
    key = keys("profile-media-type")
    origin.directory(
        wba_directory([active_jwk(key.x)]),
        content_type=NO_CONTENT_TYPE if served is None else served,
    )
    with pytest.raises(DirectoryUnavailableError):
        _resolver(own_client(origin), clock).resolve(key.thumbprint, origin.url)


def test_a_directory_reached_through_a_redirect_is_unavailable(
    origin: Origin,
    origins: Callable[..., Origin],
    own_client: Callable[..., Any],
    keys: Keys,
    clock: Clock,
) -> None:
    # The injected client follows redirects; the directory fetch refuses them
    # whatever the client's policy, so the key published at the target is never read.
    other = origins()
    key = keys("profile-redirect")
    other.directory(wba_directory([active_jwk(key.x)]))
    origin.route(WBA_DIRECTORY_PATH, Answer.redirect(other.url + WBA_DIRECTORY_PATH))
    with pytest.raises(RedirectRefusedError) as caught:
        _resolver(own_client(origin), clock).resolve(key.thumbprint, origin.url)
    assert isinstance(caught.value, DirectoryUnavailableError)


def test_each_signature_resolves_in_its_own_directory(
    origin: Origin,
    origins: Callable[..., Origin],
    own_client: Callable[..., Any],
    keys: Keys,
    clock: Clock,
) -> None:
    other = origins()
    agent, broker = keys("profile-agent"), keys("profile-broker")
    origin.directory(wba_directory([active_jwk(agent.x)]))
    other.directory(wba_directory([active_jwk(broker.x)]))
    request = HttpRequest(method="POST", url=_URL, body=_BODY)
    first = sign_request(
        request,
        signer_seed=agent.seed,
        keyid=agent.thumbprint,
        options=SignOptions(created=_CREATED, expires=_CREATED + 300, signature_agent=origin.url),
    )
    second = append_signature(
        replace(request, headers=vector_headers(first)),
        signer_seed=broker.seed,
        keyid=broker.thumbprint,
        options=SignOptions(created=_CREATED, expires=_CREATED + 300, signature_agent=other.url),
    )
    headers = vector_headers(second)
    http = own_client(origin)

    def verify(signature_agent: str) -> MultisigVerdict:
        return verify_multisig_request_server(
            HttpRequest(
                method="POST",
                url=_URL,
                body=_BODY,
                headers={**headers, "signature-agent": signature_agent},
            ),
            resolver=_resolver(http, clock),
            replay_store=MemoryReplayStore(),
            now=_CREATED + 10,
        )

    verdict = verify(second.signature_agent)
    assert verdict.valid is True, verdict.reason
    assert verdict.directories == (origin.url, other.url)

    # Point the broker's member at the agent's directory: its keyid is looked up there,
    # where it is not published, and the request is refused.
    swapped = f'sig1="{origin.url}", sig2="{origin.url}"'
    refused = verify(swapped)
    assert refused.valid is False
    assert refused.reason == "signature"


def test_a_clock_outside_the_key_validity_still_fails_closed(
    origin: Origin, own_client: Callable[..., Any], keys: Keys, clock: Clock
) -> None:
    # The profile adds checks; it does not replace the validity window.
    key = keys("profile-validity")
    origin.directory(wba_directory([active_jwk(key.x)]))
    clock.set(ANCHOR + 2 * HOUR)
    r = WBAKeyResolver(WBAKeyResolverOptions(http=own_client(origin), now=clock.now))
    with pytest.raises(KeyExpiredError):
        r.resolve(key.thumbprint, origin.url)
