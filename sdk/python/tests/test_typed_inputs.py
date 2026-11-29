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
from harness.client import (
    ASYNC_CLASSES,
    FACE_IDS,
    FACES,
    NO_MESSAGE_VERBS,
    SYNC_CLASSES,
    VERB_CASES,
    Face,
    Recorder,
    VerbCase,
    account_config,
    verb_answer,
)
from wire.models import (
    GetAccountStatusRequest,
    RefreshCatalogRequest,
    ResourceQuery,
)

import fora_sdk
from fora_sdk.client import CallError, CallErrorKind

_CASE_IDS = [f"{c.verb}-{i}" for i, c in enumerate(VERB_CASES)]


def _send_into(face: Face, case: VerbCase, message: Any, rec: Recorder) -> None:
    config = account_config()
    if face.name == "async":
        client: Any = ASYNC_CLASSES[case.face_class](config, http=rec.async_())
    else:
        client = SYNC_CLASSES[case.face_class](config, http=rec.sync())
    face.run(getattr(client, case.verb)(message))


def _send(face: Face, case: VerbCase, message: Any) -> Recorder:
    rec = Recorder(verb_answer())
    _send_into(face, case, message, rec)
    return rec


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
@pytest.mark.parametrize("case", VERB_CASES, ids=_CASE_IDS)
def test_the_model_and_the_equivalent_dict_send_the_same_bytes(face: Face, case: VerbCase) -> None:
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


@pytest.mark.parametrize("case", VERB_CASES, ids=_CASE_IDS)
def test_to_wire_renders_only_the_fields_the_caller_set_under_proto_names(case: VerbCase) -> None:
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
            VerbCase("get_account_status", "Client", GetAccountStatusRequest, {}),
            CallErrorKind.NOT_SENT,
        ),
        (
            VerbCase("discover", "Client", ResourceQuery, {"uris": ["https://site.test/a"]}),
            CallErrorKind.MALFORMED,
        ),
        (
            VerbCase(
                "refresh_catalog", "CatalogClient", RefreshCatalogRequest, {"tenant_id": "tenant-1"}
            ),
            CallErrorKind.NOT_SENT,
        ),
    ],
    ids=["account-no-recipient", "discover-no-recipient", "catalog-no-recipient"],
)
def test_a_model_is_refused_exactly_where_its_dict_is_and_nothing_is_sent(
    face: Face, case: VerbCase, kind: CallErrorKind
) -> None:
    """``model_construct`` builds a model that skips validation, so the required
    recipient can be missing. The verb refuses it with the same class it gives the
    equivalent dict, before anything is signed."""
    refusals = []
    for message in (dict(case.message), case.model.model_construct(**case.message)):
        rec = Recorder(verb_answer())
        with pytest.raises(CallError) as caught:
            _send_into(face, case, message, rec)
        assert rec.seen == []
        refusals.append((caught.value.kind, caught.value.op))

    assert refusals[0] == refusals[1]
    assert refusals[0][0] is kind


@pytest.mark.parametrize("faces", [ASYNC_CLASSES, SYNC_CLASSES], ids=["async", "sync"])
def test_every_verb_that_takes_a_request_message_is_covered(faces: dict[str, Any]) -> None:
    """A verb added to a client face without a case in VERB_CASES would accept a model
    untested. Every public verb has a case there or is named in NO_MESSAGE_VERBS."""
    public = {
        name
        for cls in faces.values()
        for name, member in vars(cls).items()
        if not name.startswith("_") and inspect.isfunction(member)
    }
    covered = {case.verb for case in VERB_CASES}

    assert covered | set(NO_MESSAGE_VERBS) == public
    assert covered.isdisjoint(NO_MESSAGE_VERBS)
