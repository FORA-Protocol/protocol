"""The deprecated ``scheme`` and ``port`` arguments warn when they are passed.

The warning is Python's own: Go marks the options ``Deprecated:`` and TypeScript
``@deprecated``, and neither warns at run time. What each value of the arguments is
refused or accepted with is pinned for all three SDKs by deprecated-option-vectors.json,
which test_resolvers_deprecated_option_parity.py replays.
"""

from __future__ import annotations

import warnings

import pytest
from resolvers_harness import recording_client

from fora_sdk.resolvers import (
    WellKnownEndpointResolver,
    WellKnownRequirementsReader,
    create_wba_offer_directory_fetch,
    read_manifest,
    read_wba_directory,
)
from fora_sdk.resolvers.errors import DirectoryUnavailableError


def test_each_argument_passed_with_its_default_value_still_warns() -> None:
    """A caller that passes the default explicitly is broken by the removal too, so the
    warning depends on whether the argument was passed, not on its value."""
    client, _dialled = recording_client()
    with pytest.warns(DeprecationWarning) as record, client:
        WellKnownEndpointResolver(scheme="https")
        WellKnownRequirementsReader(scheme="https")
        create_wba_offer_directory_fetch(scheme="", port="")
        with pytest.raises(DirectoryUnavailableError):
            read_manifest("exchange.example", scheme="https", http=client)
    messages = [str(w.message) for w in record]
    assert messages == [
        "WellKnownEndpointResolver(scheme=...) is deprecated, removed in 2.0",
        "WellKnownRequirementsReader(scheme=...) is deprecated, removed in 2.0",
        "create_wba_offer_directory_fetch(scheme=...) is deprecated, removed in 2.0",
        "create_wba_offer_directory_fetch(port=...) is deprecated, removed in 2.0",
        "read_manifest(scheme=...) is deprecated, removed in 2.0",
    ]


def test_omitting_the_deprecated_arguments_warns_nothing() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        WellKnownEndpointResolver()
        WellKnownRequirementsReader()
        create_wba_offer_directory_fetch()


def test_the_warning_names_the_line_that_passed_the_argument() -> None:
    with pytest.warns(DeprecationWarning) as record:
        WellKnownEndpointResolver(scheme="https")
        create_wba_offer_directory_fetch(port="443")
        with pytest.raises(ValueError):
            read_wba_directory("not a host", scheme="https")
    assert [w.filename for w in record] == [__file__, __file__, __file__]
