"""The verdict of an RFC 9421 request verification, shared by :mod:`fora_sdk.httpsig` and
:mod:`fora_sdk.server_verify`, which import each other's faces. It lives apart so neither
has to import the other late.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["VerifiedRequest"]


@dataclass(frozen=True)
class VerifiedRequest:
    """Verdict of an RFC 9421 request verification.

    ``signature_agent`` is, on success, the https origin of the key directory the
    signature's own covered Signature-Agent member names, the directory its keyid was
    resolved in; its host is the signer's identity. ``key_directory`` is, on success, that
    directory's URL, ``https://<origin>/.well-known/http-message-signatures-directory``,
    with a member that carried the bare origin completed to it (Go
    ``VerifiedRequest.KeyDirectory``). ``accept_signature`` is, on a refusal for a missing
    component, a wrong tag, a refused Signature-Agent member or a request carrying no
    signature, the Accept-Signature value to answer with
    (:func:`fora_sdk.wba.accept_signature`); None otherwise. ``missing_component``
    is, when :func:`verify_request` refuses with reason ``"missing_component"``, the
    lowercase name of the component the signature omits (Go
    ``MissingComponentError.Component``); None otherwise.
    """

    valid: bool
    reason: str | None = None
    signature_agent: str | None = None
    accept_signature: str | None = None
    missing_component: str | None = None
    key_directory: str | None = None
