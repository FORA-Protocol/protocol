"""Typed request inputs: every dict-taking verb also accepts the generated request model.

A caller holding a generated model (``wire.models.UsageReport`` and the rest) should not
have to hand-convert it to a dict, and two conversions written in two places are two
dialects of the same wire. ``fora_sdk.to_wire`` is the ONE serializer: it renders a model
to the proto-JSON object with proto field names, leaving out every field the caller did
not set, and every verb runs a model through it before the envelope is stamped.

The property this suite pins is byte-identity: a verb given the model sends exactly the
bytes it sends for the equivalent dict. That is captured at the injected transport, on
both faces, for every verb that takes a request message.

``execute`` is outside this clause: it takes a ``VerifiedOffer`` (a token only the offer
verifier can mint) and builds the whole TransactionRequest itself, so there is no request
message for a caller to pass. ``fetch`` takes a signed delivery URL, not a message.
"""

from __future__ import annotations

import copy
import inspect
from typing import Any

import pytest
from account_harness import account_config
from client_harness import FACE_IDS, FACES, Face
from responders import Recorder
from typed_input_cases import CASES, OUTSIDE_THE_CLAUSE, Case, any_answer
from wire.models import (
    GetAccountStatusRequest,
    RefreshCatalogRequest,
    ResourceQuery,
)

import fora_sdk
from fora_sdk.client import CallError, CallErrorKind

_CASE_IDS = [f"{c.verb}-{i}" for i, c in enumerate(CASES)]
#: The client classes whose verbs this clause covers. AdminClient's verbs take requests the
#: strict-request tests drive.
_TYPED_CLASSES = ("Client", "BrokerClient", "CatalogClient")


def _send_into(face: Face, case: Case, message: Any, rec: Recorder) -> None:
    client = face.build(case.face_class, account_config(), rec)
    face.run(getattr(client, case.verb)(message))


def _send(face: Face, case: Case, message: Any) -> Recorder:
    rec = Recorder(any_answer())
    _send_into(face, case, message, rec)
    return rec


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
@pytest.mark.parametrize("case", CASES, ids=_CASE_IDS)
def test_the_model_and_the_equivalent_dict_send_the_same_bytes(face: Face, case: Case) -> None:
    from_dict = _send(face, case, copy.deepcopy(case.message))
    model = case.model.model_validate(case.message)
    before = model.model_copy(deep=True)

    from_model = _send(face, case, model)

    assert len(from_dict.seen) == 1
    assert len(from_model.seen) == 1
    assert from_model.seen[0].url == from_dict.seen[0].url
    assert from_model.seen[0].content == from_dict.seen[0].content
    # The caller's model crossed a boundary as an argument, not as a buffer to stamp.
    assert model == before
    assert model.model_fields_set == before.model_fields_set


@pytest.mark.parametrize("case", CASES, ids=_CASE_IDS)
def test_to_wire_renders_only_the_fields_the_caller_set_under_proto_names(case: Case) -> None:
    model = case.model.model_validate(case.message)

    assert fora_sdk.to_wire(model) == case.message


def test_to_wire_leaves_declared_defaults_off_the_wire() -> None:
    """A model built with only ``exchange`` set renders only ``exchange``. Its declared
    defaults (``ver`` is ``""``, the extension members are ``None``) stay off the wire,
    so the SDK still stamps ``ver`` the way it does for a dict."""
    assert fora_sdk.to_wire(GetAccountStatusRequest(exchange="exchange.test")) == {
        "exchange": "exchange.test"
    }


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
@pytest.mark.parametrize(
    ("case", "kind"),
    [
        (
            Case("get_account_status", "Client", GetAccountStatusRequest, {}),
            CallErrorKind.NOT_SENT,
        ),
        (
            Case("discover", "Client", ResourceQuery, {"uris": ["https://site.test/a"]}),
            CallErrorKind.MALFORMED,
        ),
        (
            Case(
                "refresh_catalog", "CatalogClient", RefreshCatalogRequest, {"tenant_id": "tenant-1"}
            ),
            CallErrorKind.NOT_SENT,
        ),
    ],
    ids=["account-no-recipient", "discover-no-recipient", "catalog-no-recipient"],
)
def test_a_model_is_refused_exactly_where_its_dict_is_and_nothing_is_sent(
    face: Face, case: Case, kind: CallErrorKind
) -> None:
    """``model_construct`` builds a model that skips validation, so the required
    recipient can be missing. The verb refuses it with the same class it gives the
    equivalent dict, before anything is signed."""
    refusals = []
    for message in (dict(case.message), case.model.model_construct(**case.message)):
        rec = Recorder(any_answer())
        with pytest.raises(CallError) as caught:
            _send_into(face, case, message, rec)
        assert rec.seen == []
        refusals.append((caught.value.kind, caught.value.op))

    assert refusals[0] == refusals[1]
    assert refusals[0][0] is kind


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_every_verb_that_takes_a_request_message_is_covered(face: Face) -> None:
    """A verb added to a client face without a case here would accept a model untested.
    Every public verb is either covered above or named as outside the clause."""
    public = {
        name
        for cls in _TYPED_CLASSES
        for name, member in vars(face.classes[cls]).items()
        if not name.startswith("_") and inspect.isfunction(member)
    }
    covered = {case.verb for case in CASES}

    assert covered | set(OUTSIDE_THE_CLAUSE) == public
    assert covered.isdisjoint(OUTSIDE_THE_CLAUSE)
