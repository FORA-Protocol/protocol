"""The public document readers, driven against a TLS origin on the peer network.

Each reader fetches through the SDK's guarded client, trusting the origin's test CA through
``verify=``: the path under test is the default one. Two tests show the guard refusing what
it refuses by default: a loopback address and plain http.

The verdicts on the bytes themselves are pinned across the three languages by the
document-check and license-digest corpora; this suite proves the readers reach those
checks over HTTP, and that each failure leaves as its typed error rather than as None.
"""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clocks import ANCHOR
from harness.origin import (
    LICENSE_PATH,
    NO_CONTENT_TYPE,
    REVOCATION_PATH,
    UNMATCHED_DIGEST,
    Origin,
    active_jwk,
    caused_by,
    manifest,
    revocations,
    rfc3339,
    wba_directory,
)
from harness.verbs import TERMS_DIGEST
from wire.models import License

from fora_sdk import StrictViolationError, check_strict, refusal_reason
from fora_sdk.resolvers import (
    MANIFEST_MEDIA_TYPE,
    WBA_DIRECTORY_MEDIA_TYPE,
    WBA_DIRECTORY_PATH,
    DigestMismatchError,
    DirectoryResponseUnsignedError,
    DirectoryUnavailableError,
    DocumentNotFoundError,
    ManifestVersionRefusedError,
    MediaTypeRefusedError,
    RedirectRefusedError,
    read_license_document,
    read_manifest,
    read_revocation_list,
    read_wba_directory,
)
from fora_sdk.resolvers._ssrf import SsrfError
from fora_sdk.wire import WellKnownPath

if TYPE_CHECKING:
    from harness.blocked import Blocked
    from harness.keys import Keys
    from harness.peers import PeerFactory

LICENSE_TEXT = b"Licensed for retrieval-augmented answers, attribution required.\n"


def _other(peers: PeerFactory) -> Origin:
    """A second origin, the target of a redirect."""
    served = peers("peer", Origin)
    assert isinstance(served, Origin)
    return served


def _served_as(document: dict[str, Any], content_type: str | None) -> Answer:
    """``document`` as JSON under ``content_type``, or under none when that is ``None``."""
    headers = {} if content_type is None else {"content-type": content_type}
    return Answer.bytes(json.dumps(document).encode(), headers=headers)


def _license(origin: Origin, body: bytes = LICENSE_TEXT, method: str = "sha256") -> License:
    digest = hashlib.new(method, body).hexdigest()
    return License(uri=origin.license_url(), uri_digest=f"{method}:{digest}")


# --- manifest ---------------------------------------------------------------------------


def test_read_manifest_returns_the_parsed_manifest_and_its_media_type(origin: Origin) -> None:
    origin.manifest(manifest("https://" + origin.host + "/rpc"))
    doc = read_manifest(origin.host, verify=origin.trust)
    assert doc.message.role is not None
    assert doc.message.role.value == "ROLE_EXCHANGE"
    assert doc.message.endpoint == "https://" + origin.host + "/rpc"
    assert doc.media_type == MANIFEST_MEDIA_TYPE
    assert doc.url == origin.url + WellKnownPath


def test_read_manifest_accepts_media_type_parameters(origin: Origin) -> None:
    origin.manifest(_served_as(manifest(), "Application/JSON; charset=utf-8"))
    assert read_manifest(origin.host, verify=origin.trust).media_type == MANIFEST_MEDIA_TYPE


def test_read_manifest_refuses_an_unknown_member(origin: Origin) -> None:
    doc = manifest()
    doc["endpoints"] = [f"{origin.url}/rpc"]  # misspelled endpoint
    origin.manifest(doc)
    with pytest.raises(StrictViolationError) as caught:
        read_manifest(origin.host, verify=origin.trust)
    assert caught.value.message_name == "fora.v1.WellKnownManifest"
    assert "endpoints" in caught.value.violation


def test_read_manifest_refuses_a_broken_cross_field_rule(origin: Origin) -> None:
    doc = manifest()
    doc["terms_digest"] = TERMS_DIGEST  # a digest with no terms_uri
    origin.manifest(doc)
    with pytest.raises(StrictViolationError, match="cross-field"):
        read_manifest(origin.host, verify=origin.trust)


def test_read_manifest_refuses_the_wrong_media_type(origin: Origin) -> None:
    origin.manifest(_served_as(manifest(), "text/plain"))
    with pytest.raises(MediaTypeRefusedError, match="text/plain"):
        read_manifest(origin.host, verify=origin.trust)


def test_read_manifest_refuses_a_missing_media_type(origin: Origin) -> None:
    origin.manifest(_served_as(manifest(), None))
    with pytest.raises(MediaTypeRefusedError, match="no media type"):
        read_manifest(origin.host, verify=origin.trust)


def test_read_manifest_reads_the_version_before_anything_else(origin: Origin) -> None:
    doc = manifest(ver="2.0")
    doc["not_a_member"] = True  # would be a strict violation, but ver is read first
    origin.manifest(doc)
    with pytest.raises(ManifestVersionRefusedError):
        read_manifest(origin.host, verify=origin.trust)


def test_read_manifest_reports_a_missing_document_as_not_found(origin: Origin) -> None:
    # A 404 is an unavailable document that says which, so a caller can tell an absent
    # manifest from an unreachable host; a 503 is unavailable and nothing more.
    origin.manifest(Answer.bytes(status=404))
    with pytest.raises(DocumentNotFoundError) as caught:
        read_manifest(origin.host, verify=origin.trust)
    assert isinstance(caught.value, DirectoryUnavailableError)
    assert not isinstance(caught.value, RedirectRefusedError)
    origin.manifest(Answer.bytes(status=503))
    with pytest.raises(DirectoryUnavailableError) as unavailable:
        read_manifest(origin.host, verify=origin.trust)
    assert not isinstance(unavailable.value, DocumentNotFoundError)


def test_read_manifest_refuses_a_value_that_is_not_a_bare_host(origin: Origin) -> None:
    with pytest.raises(ValueError, match="not a bare host"):
        read_manifest(origin.host + "/elsewhere", verify=origin.trust)
    assert origin.hits(WellKnownPath) == 0


def test_read_manifest_dials_through_the_ssrf_guard(blocked: Blocked) -> None:
    """The default client refuses a loopback address before it dials."""
    with pytest.raises(DirectoryUnavailableError) as caught:
        read_manifest(blocked.host)
    assert caused_by(caught.value, SsrfError)
    assert blocked.connections == 0


def test_read_revocation_list_refuses_plaintext(origin: Origin) -> None:
    origin.revocations(revocations(ANCHOR, []))
    with pytest.raises(DirectoryUnavailableError) as caught:
        read_revocation_list(f"http://{origin.host}{REVOCATION_PATH}", verify=origin.trust)
    assert refusal_reason(caught.value) == "scheme_refused"
    assert origin.hits(REVOCATION_PATH) == 0


def test_read_wba_directory_refuses_a_plaintext_url(origin: Origin) -> None:
    """The default client refuses an http URL for its scheme, whatever its address."""
    with pytest.raises(DirectoryUnavailableError) as caught:
        read_wba_directory("http://" + origin.host + WBA_DIRECTORY_PATH, verify=origin.trust)
    assert refusal_reason(caught.value) == "scheme_refused"
    assert origin.hits(WBA_DIRECTORY_PATH) == 0


@pytest.mark.parametrize(
    "url",
    ["https://::1/.well-known/x", "https://xn--abc-.example/.well-known/x"],
    ids=["an unbracketed IPv6 literal", "an A-label the IDNA codec refuses"],
)
def test_read_wba_directory_refuses_a_url_that_does_not_form_a_request(url: str) -> None:
    """A full URL is read as given, so one that does not form a request is refused with
    ``malformed_url`` before anything is dialled."""
    with pytest.raises(DirectoryUnavailableError) as caught:
        read_wba_directory(url)
    assert refusal_reason(caught.value) == "malformed_url"


# --- WBA directory ----------------------------------------------------------------------


def test_read_wba_directory_by_domain_and_by_url(origin: Origin, keys: Keys) -> None:
    key = keys("key")
    origin.directory(wba_directory([active_jwk(key.x)], origin.revocation_url()))
    by_domain = read_wba_directory(origin.host, verify=origin.trust)
    by_url = read_wba_directory(origin.url + WBA_DIRECTORY_PATH, verify=origin.trust)
    for doc in (by_domain, by_url):
        assert [k.x for k in doc.message.keys or []] == [key.x]
        assert doc.message.revocation_url == origin.revocation_url()
        assert doc.media_type == WBA_DIRECTORY_MEDIA_TYPE
        assert doc.url == origin.url + WBA_DIRECTORY_PATH


@pytest.mark.parametrize("served", ["application/json", "application/jwk-set+json", None])
def test_read_wba_directory_refuses_any_other_media_type(
    origin: Origin, keys: Keys, served: str | None
) -> None:
    origin.directory(
        wba_directory([active_jwk(keys("key").x)]),
        content_type=NO_CONTENT_TYPE if served is None else served,
    )
    with pytest.raises(MediaTypeRefusedError, match="http-message-signatures-directory"):
        read_wba_directory(origin.host, verify=origin.trust)


def test_read_wba_directory_refuses_a_key_that_did_not_sign_the_response(
    origin: Origin, keys: Keys
) -> None:
    # One listed key signed, the other did not: the public reader requires every listed
    # key to have signed.
    signed = keys("signed")
    unsigned = keys.unsigned("unsigned")
    origin.directory(wba_directory([active_jwk(signed.x), active_jwk(unsigned.x)]))
    with pytest.raises(DirectoryResponseUnsignedError, match="1 of 2"):
        read_wba_directory(origin.host, verify=origin.trust)


def test_read_wba_directory_refuses_a_redirect(
    origin: Origin, keys: Keys, peers: PeerFactory
) -> None:
    # The directory's address is the origin its signer committed to: a redirect would
    # hand key lookup to another one, so the reader never follows it. The refusal names
    # the read and its status, never the Location.
    other = _other(peers)
    other.directory(wba_directory([active_jwk(keys("key").x)]))
    target = other.url + WBA_DIRECTORY_PATH
    assert read_wba_directory(target, verify=origin.trust).url == target
    origin.route(WBA_DIRECTORY_PATH, Answer.redirect(target))
    with pytest.raises(RedirectRefusedError) as caught:
        read_wba_directory(origin.host, verify=origin.trust)
    assert isinstance(caught.value, DirectoryUnavailableError)
    assert not isinstance(caught.value, DocumentNotFoundError)
    assert other.host not in str(caught.value)


@pytest.mark.parametrize("status", [300, 302, 304])
def test_read_wba_directory_refuses_any_3xx(origin: Origin, status: int) -> None:
    # Whether or not the HTTP client would follow it: a 300, a 304, or a 302 that names
    # no Location is a redirect answer all the same.
    origin.directory(Answer.bytes(status=status))
    with pytest.raises(RedirectRefusedError, match=f"status {status}"):
        read_wba_directory(origin.host, verify=origin.trust)


def test_read_wba_directory_a_location_httpx_cannot_parse(origin: Origin) -> None:
    # httpx parses the Location even with redirects off, and rejects one it cannot read
    # before the read sees the status: the read reports an unavailable directory, not a
    # refused redirect. Nothing is fetched from it either way. The TypeScript read sees
    # the status first and reports a refused redirect.
    origin.route(WBA_DIRECTORY_PATH, Answer.redirect("http://[::1"))
    with pytest.raises(DirectoryUnavailableError) as caught:
        read_wba_directory(origin.host, verify=origin.trust)
    assert not isinstance(caught.value, RedirectRefusedError)


def test_read_wba_directory_refuses_a_key_carrying_a_kid(origin: Origin, keys: Keys) -> None:
    jwk = active_jwk(keys("key").x)
    jwk["kid"] = "k1"  # the directory identifies keys by thumbprint, never by kid
    origin.directory(wba_directory([jwk]))
    with pytest.raises(StrictViolationError, match="kid"):
        read_wba_directory(origin.host, verify=origin.trust)


def test_read_wba_directory_judges_response_signatures_at_now(origin: Origin, keys: Keys) -> None:
    # The reader judges the response signatures at ``now`` (unix seconds), and at the
    # wall clock by default.
    created = 1_000_000_000
    key = keys("key")
    origin.directory(wba_directory([active_jwk(key.x)]), window=(created, created + 60))
    doc = read_wba_directory(origin.host, now=created + 30, verify=origin.trust)
    assert [k.x for k in doc.message.keys or []] == [key.x]
    with pytest.raises(DirectoryResponseUnsignedError):
        read_wba_directory(origin.host, verify=origin.trust)


def test_read_wba_directory_reports_an_unpublished_directory(origin: Origin) -> None:
    with pytest.raises(DocumentNotFoundError) as caught:
        read_wba_directory(origin.host, verify=origin.trust)
    assert isinstance(caught.value, DirectoryUnavailableError)


# --- revocation list --------------------------------------------------------------------


def test_read_revocation_list_returns_the_snapshot(origin: Origin, keys: Keys) -> None:
    tp = keys("key").thumbprint
    origin.revocations(revocations(ANCHOR, [tp]))
    doc = read_revocation_list(origin.revocation_url(), verify=origin.trust)
    assert doc.message.revoked == [tp]
    assert doc.message.as_of == ANCHOR
    assert doc.url == origin.url + REVOCATION_PATH


def test_read_revocation_list_follows_a_redirect(
    origin: Origin, keys: Keys, peers: PeerFactory
) -> None:
    # Unlike a key directory, a revocation list may move: the reader follows the
    # redirect to the document.
    other = _other(peers)
    tp = keys("key").thumbprint
    other.revocations(revocations(ANCHOR, [tp]))
    origin.route(REVOCATION_PATH, Answer.redirect(other.revocation_url()))
    assert read_revocation_list(origin.revocation_url(), verify=origin.trust).message.revoked == [
        tp
    ]


def test_read_revocation_list_reports_a_redirect_to_a_missing_list_as_not_found(
    origin: Origin, peers: PeerFactory
) -> None:
    # A followed redirect that ends at a 404 is a missing document, never a refused
    # redirect: only a key directory refuses one outright.
    other = _other(peers)
    other.revocations(revocations(ANCHOR, []))
    origin.route(REVOCATION_PATH, Answer.redirect(other.revocation_url()))
    assert read_revocation_list(origin.revocation_url(), verify=origin.trust).message.revoked == []
    origin.route(REVOCATION_PATH, Answer.redirect(other.url + "/missing.json"))
    with pytest.raises(DocumentNotFoundError) as caught:
        read_revocation_list(origin.revocation_url(), verify=origin.trust)
    assert not isinstance(caught.value, RedirectRefusedError)


def test_read_revocation_list_refuses_an_unknown_member(origin: Origin) -> None:
    origin.revocations({"as_of": rfc3339(ANCHOR), "revoked": [], "next": "x"})
    with pytest.raises(StrictViolationError, match="next"):
        read_revocation_list(origin.revocation_url(), verify=origin.trust)


def test_read_revocation_list_refuses_a_timestamp_that_is_not_rfc3339(origin: Origin) -> None:
    origin.revocations({"as_of": "yesterday", "revoked": []})
    with pytest.raises(StrictViolationError, match="as_of"):
        read_revocation_list(origin.revocation_url(), verify=origin.trust)


# --- license document -------------------------------------------------------------------


@pytest.mark.parametrize("method", ["sha256", "sha384", "sha512"])
def test_read_license_document_verifies_the_digest(origin: Origin, method: str) -> None:
    origin.route(
        LICENSE_PATH,
        Answer.bytes(LICENSE_TEXT, headers={"content-type": "text/plain; charset=utf-8"}),
    )
    lic = _license(origin, method=method)
    doc = read_license_document(lic, verify=origin.trust)
    assert doc.body == LICENSE_TEXT
    assert doc.digest == lic.uri_digest
    assert doc.media_type == "text/plain"
    assert doc.url == origin.license_url()


def test_read_license_document_refuses_a_digest_mismatch(origin: Origin) -> None:
    lic = _license(origin)
    origin.license(LICENSE_TEXT + b"Amended after the offer was signed.\n")
    with pytest.raises(DigestMismatchError):
        read_license_document(lic, verify=origin.trust)


def test_read_license_document_refuses_a_uri_without_a_digest(origin: Origin) -> None:
    origin.license(LICENSE_TEXT)
    with pytest.raises(StrictViolationError, match=r"license\.digest_required_with_uri"):
        read_license_document(License(uri=origin.license_url()))


def test_read_license_document_refuses_a_license_with_no_uri() -> None:
    with pytest.raises(ValueError, match="no uri"):
        read_license_document(License(id="CC-BY-4.0"))


def test_read_license_document_reports_a_scheme_it_will_not_dial() -> None:
    lic = License(uri="tdl:ai-terms/2026", uri_digest=UNMATCHED_DIGEST)
    with pytest.raises(DirectoryUnavailableError):
        read_license_document(lic)


# --- the public strict check ------------------------------------------------------------


def test_check_strict_accepts_a_valid_message_and_names_a_violation() -> None:
    check_strict("fora.v1.KeyRevocationList", {"as_of": rfc3339(ANCHOR), "revoked": []})
    with pytest.raises(StrictViolationError) as caught:
        check_strict("fora.v1.KeyRevocationList", {"revokedd": []})
    assert caught.value.message_name == "fora.v1.KeyRevocationList"
    assert "revokedd" in caught.value.violation


def test_check_strict_refuses_the_lower_camel_spelling() -> None:
    with pytest.raises(StrictViolationError, match="termsUri"):
        check_strict("fora.v1.WellKnownManifest", {"role": "ROLE_EXCHANGE", "termsUri": "x"})


def test_check_strict_reads_null_as_absent() -> None:
    check_strict("fora.v1.WellKnownManifest", {"role": "ROLE_EXCHANGE", "endpoint": None})


def test_check_strict_raises_for_a_message_with_no_schema() -> None:
    with pytest.raises(KeyError):
        check_strict("fora.v1.NoSuchMessage", {})
