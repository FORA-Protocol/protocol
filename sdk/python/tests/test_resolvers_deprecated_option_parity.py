"""Replays deprecated-option-vectors.json: what each value of the deprecated ``scheme``
and ``port`` arguments is accepted or refused with.

The Go oracle (``sdk/go/resolvers/gen_deprecated_option_vectors_test.go``) emits every row
by driving its own face through a recording client. This replay drives the same face
through this SDK's public API with the harness's ``Recorder``, and compares the
token :func:`fora_sdk.refusal_reason` reads from the face's error with the row's outcome, the
URL the face requested with ``dials``, and, for the two client rows, the
:class:`~fora_sdk.client.errors.CallError` kind with ``call_kind``.

The offer-directory fetch answers ``None`` for every failure, so a refusal cannot be read
through it: its refused rows are replayed as ``None`` with nothing dialled.

A refused argument dials nothing and runs no guard check, so its refusal is a plain
:class:`~fora_sdk.RefusalError`, as in Go and TypeScript, and no
:class:`~fora_sdk.resolvers.SsrfError` is in its cause chain.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import httpx
import pytest
from conftest import GO_RESOLVERS_TESTDATA, load_json
from recorder import Recorder
from resolver_faces import HOST_FACES

from fora_sdk import refusal_reason
from fora_sdk import sync as blocking
from fora_sdk.client import ClientConfig
from fora_sdk.client.errors import CallError
from fora_sdk.resolvers import SsrfError, WellKnownEndpointResolver, WellKnownRequirementsReader

if TYPE_CHECKING:
    from collections.abc import Callable

_VECTORS = load_json(GO_RESOLVERS_TESTDATA / "deprecated-option-vectors.json")["vectors"]
_HOME = "https://home.example"


def _options(vector: dict[str, Any], http: httpx.Client) -> dict[str, Any]:
    """The arguments the row sets: the recording client, its deprecated option, and its
    allow overlay, where "none" rejects every host and an empty allow sets none."""
    options: dict[str, Any] = {"http": http, vector["option"]: vector["value"]}
    if vector["allow"] == "none":
        options["allow"] = lambda _host: False
    return options


def _report_usage(vector: dict[str, Any], http: httpx.Client) -> object:
    resolver = WellKnownEndpointResolver(**_options(vector, http))
    client = blocking.Client(ClientConfig(base_url=_HOME, endpoint_resolver=resolver))
    with client:
        return client.report_usage({"exchange": vector["target"]})


def _register(vector: dict[str, Any], http: httpx.Client) -> object:
    reader = WellKnownRequirementsReader(**_options(vector, http))
    client = blocking.Client(ClientConfig(base_url=_HOME, registration_requirements=reader))
    with client:
        return client.register({"exchange": vector["target"]})


# The two client rows drive the well-known faces through the client; every other row
# names a host face of the harness.
_CLIENT_FACES: dict[str, Callable[[dict[str, Any], httpx.Client], object]] = {
    "client_report_usage": _report_usage,
    "client_register": _register,
}


def _call(vector: dict[str, Any], http: httpx.Client) -> object:
    face = vector["face"]
    if face in _CLIENT_FACES:
        return _CLIENT_FACES[face](vector, http)
    return HOST_FACES[face](vector["target"], **_options(vector, http))


def _has_guard_refusal(exc: BaseException | None) -> bool:
    """Whether a guard refusal, an :class:`SsrfError`, is in ``exc``'s cause chain."""
    while exc is not None:
        if isinstance(exc, SsrfError):
            return True
        exc = exc.__cause__
    return False


def _run(vector: dict[str, Any]) -> tuple[object, BaseException | None, list[str]]:
    """The face's result, the exception it raised (or None), and what it dialled."""
    recorder = Recorder(status=404)
    with recorder.sync() as client:
        try:
            return _call(vector, client), None, recorder.urls()
        except Exception as exc:  # the refusal is compared, not handled
            return None, exc, recorder.urls()


@pytest.mark.parametrize(
    "vector", _VECTORS, ids=[f"deprecated-option#{v['name']}" for v in _VECTORS]
)
# Every row passes its deprecated argument, so every call warns.
@pytest.mark.filterwarnings(r"ignore:.*\((scheme|port)=\.\.\.\) is deprecated:DeprecationWarning")
def test_deprecated_option_matches_the_oracle(vector: dict[str, Any]) -> None:
    result, exc, dialled = _run(vector)
    # Read through httpx.URL, which drops a default port as the request's URL already
    # has, so https://exchange.example:443/ names the URL the face requested.
    want_dials = [str(httpx.URL(vector["dials"]))] if vector["dials"] else []
    assert dialled == want_dials, f"dialled {dialled}, want {want_dials} (error: {exc!r})"
    if vector["face"] == "offer_directory_fetch":
        if vector["outcome"] != "accepted":
            assert result is None
        return
    reason = refusal_reason(exc)
    got = f"refused:{reason}" if reason else "accepted"
    assert got == vector["outcome"], f"error: {exc!r}"
    assert not _has_guard_refusal(exc), f"error: {exc!r}"
    if vector["call_kind"]:
        assert isinstance(exc, CallError)
        assert exc.kind.value == vector["call_kind"]
