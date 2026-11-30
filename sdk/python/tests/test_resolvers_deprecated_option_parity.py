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
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from conftest import GO_RESOLVERS_TESTDATA, load_json
from recorder import Recorder

from fora_sdk import refusal_reason
from fora_sdk import sync as blocking
from fora_sdk.client import ClientConfig
from fora_sdk.client.errors import CallError
from fora_sdk.resolvers import (
    WellKnownEndpointResolver,
    WellKnownRequirementsReader,
    create_wba_offer_directory_fetch,
    read_manifest,
    read_wba_directory,
)

if TYPE_CHECKING:
    from collections.abc import Callable

_VECTORS = load_json(GO_RESOLVERS_TESTDATA / "deprecated-option-vectors.json")["vectors"]
_HOME = "https://home.example"


def _allow(vector: dict[str, Any]) -> Callable[[str], bool] | None:
    """The row's allow overlay: "none" rejects every host, and an empty allow sets none."""
    return (lambda _host: False) if vector["allow"] == "none" else None


def _endpoint_resolver(vector: dict[str, Any], http: httpx.Client) -> WellKnownEndpointResolver:
    return WellKnownEndpointResolver(http=http, scheme=vector["value"], allow=_allow(vector))


def _requirements_reader(vector: dict[str, Any], http: httpx.Client) -> WellKnownRequirementsReader:
    return WellKnownRequirementsReader(http=http, scheme=vector["value"], allow=_allow(vector))


def _offer_directory(vector: dict[str, Any], http: httpx.Client) -> object:
    if vector["option"] == "port":
        fetch = create_wba_offer_directory_fetch(http=http, port=vector["value"])
    else:
        fetch = create_wba_offer_directory_fetch(http=http, scheme=vector["value"])

    async def read() -> object:
        return await fetch(vector["target"])

    return asyncio.run(read())


def _report_usage(vector: dict[str, Any], http: httpx.Client) -> object:
    resolver = _endpoint_resolver(vector, http)
    client = blocking.Client(ClientConfig(base_url=_HOME, endpoint_resolver=resolver))
    with client:
        return client.report_usage({"exchange": vector["target"]})


def _register(vector: dict[str, Any], http: httpx.Client) -> object:
    reader = _requirements_reader(vector, http)
    client = blocking.Client(ClientConfig(base_url=_HOME, registration_requirements=reader))
    with client:
        return client.register({"exchange": vector["target"]})


_FACES: dict[str, Callable[[dict[str, Any], httpx.Client], object]] = {
    "manifest_reader": lambda v, c: read_manifest(v["target"], http=c, scheme=v["value"]),
    "wba_directory_reader": lambda v, c: read_wba_directory(v["target"], http=c, scheme=v["value"]),
    "wellknown_endpoint_resolver": lambda v, c: _endpoint_resolver(v, c).resolve_endpoint(
        v["target"]
    ),
    "registration_requirements_reader": lambda v, c: _requirements_reader(
        v, c
    ).resolve_registration_requirements(v["target"]),
    "offer_directory_fetch": _offer_directory,
    "client_report_usage": _report_usage,
    "client_register": _register,
}


def _run(vector: dict[str, Any]) -> tuple[object, BaseException | None, list[str]]:
    """The face's result, the exception it raised (or None), and what it dialled."""
    recorder = Recorder(status=404)
    with recorder.sync() as client:
        try:
            return _FACES[vector["face"]](vector, client), None, recorder.urls()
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
    if vector["call_kind"]:
        assert isinstance(exc, CallError)
        assert exc.kind.value == vector["call_kind"]
