"""The bounds of a client cannot be configured away.

A timeout or a size cap exists to stop a peer spending the caller's time and memory, so a
value that would remove it (``None``, ``nan``, infinity, a count that is not an integer, a
number that is not above zero) is refused when the configuration is built, and so is a read
cap above the one-mebibyte default. A bound is any other positive finite value. Nothing is
sent or dialled here: the refusal is at construction, so these tests need no peer.
"""

from __future__ import annotations

import math
from typing import Any

import pytest
from harness.agent import the_agent
from harness.clients import FixedRequirements

from fora_sdk import sync as blocking
from fora_sdk.client import (
    DEFAULT_CALL_TIMEOUT_SEC,
    DEFAULT_CONTENT_TIMEOUT_SEC,
    DEFAULT_MAX_CONTENT_BYTES,
    DEFAULT_MAX_RPC_READ_BYTES,
    Client,
    ClientConfig,
)

_BASE = "https://exchange.fora.test"
_SECONDS = ["call_timeout_sec", "content_timeout_sec"]
_BYTES = ["max_content_bytes", "max_rpc_read_bytes"]


def _config(**fields: Any) -> ClientConfig:
    return ClientConfig(base_url=_BASE, **fields)


@pytest.mark.parametrize("name", _SECONDS)
@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf, 0, 0.0, -1, -0.5])
def test_a_duration_that_is_not_finite_and_above_zero_is_refused(name: str, value: float) -> None:
    with pytest.raises(ValueError, match=rf"{name} must be a finite number of seconds above zero"):
        _config(**{name: value})


@pytest.mark.parametrize("name", _SECONDS)
@pytest.mark.parametrize("value", [None, "30", True, [1]])
def test_a_duration_that_is_not_a_number_is_refused(name: str, value: object) -> None:
    with pytest.raises(TypeError, match=rf"{name} must be a number of seconds"):
        _config(**{name: value})


@pytest.mark.parametrize("name", _BYTES)
@pytest.mark.parametrize("value", [0, -1, -(1 << 20)])
def test_a_size_that_is_not_above_zero_is_refused(name: str, value: int) -> None:
    with pytest.raises(ValueError, match=rf"{name} must be above zero"):
        _config(**{name: value})


@pytest.mark.parametrize("name", _BYTES)
@pytest.mark.parametrize("value", [None, 1.5, math.nan, math.inf, "8", True])
def test_a_size_that_is_not_an_integer_is_refused(name: str, value: object) -> None:
    with pytest.raises(TypeError, match=rf"{name} must be an integer number of bytes"):
        _config(**{name: value})


def test_the_rpc_read_cap_may_only_be_lowered() -> None:
    with pytest.raises(ValueError, match="may only lower the default"):
        _config(max_rpc_read_bytes=DEFAULT_MAX_RPC_READ_BYTES + 1)
    assert _config(max_rpc_read_bytes=DEFAULT_MAX_RPC_READ_BYTES).max_rpc_read_bytes == (
        DEFAULT_MAX_RPC_READ_BYTES
    )
    assert _config(max_rpc_read_bytes=1).max_rpc_read_bytes == 1


def test_any_other_positive_finite_value_is_a_bound() -> None:
    """The positive control: the refusals above are of the value, not of setting one."""
    config = _config(call_timeout_sec=0.25, content_timeout_sec=3600, max_content_bytes=1 << 40)
    assert (config.call_timeout_sec, config.content_timeout_sec, config.max_content_bytes) == (
        0.25,
        3600,
        1 << 40,
    )


def test_an_omitted_value_takes_its_default() -> None:
    config = _config()
    assert config.call_timeout_sec == DEFAULT_CALL_TIMEOUT_SEC
    assert config.content_timeout_sec == DEFAULT_CONTENT_TIMEOUT_SEC
    assert config.max_content_bytes == DEFAULT_MAX_CONTENT_BYTES
    assert config.max_rpc_read_bytes == DEFAULT_MAX_RPC_READ_BYTES


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("call_timeout_sec", None),
        ("max_rpc_read_bytes", 1 << 30),
        ("content_timeout_sec", math.nan),
    ],
)
@pytest.mark.parametrize("face", ["async", "sync"])
def test_a_client_refuses_a_bound_assigned_after_the_config_was_built(
    face: str, name: str, value: object
) -> None:
    """The configuration is a plain dataclass, so a field can be assigned after it passed
    its check; the client checks again when it is built, and so a bound removed that way
    never reaches a send."""
    # A reader of its own, so the client builds no copy of the config that checks it again.
    config = _config(signer=the_agent().signer(), registration_requirements=FixedRequirements())
    setattr(config, name, value)
    with pytest.raises((TypeError, ValueError)):
        (Client if face == "async" else blocking.Client)(config)
