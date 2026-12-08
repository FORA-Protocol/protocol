"""The bounds a registration payload meets before it reaches a schema.

Split from :mod:`fora_sdk.regschema`, which re-exports check_registration_data.
"""

from __future__ import annotations

from typing import Any, Literal

import rfc8785

# The submitted payload's size cap, measured as its RFC 8785 canonical JSON encoding.
#
# The UNIT has to be named, and that is the whole point. Every other cap in this module
# is over bytes a party actually served; registration_data is not served as bytes at all
# — it arrives as a decoded google.protobuf.Struct — so "16KB" means nothing until an
# encoding is chosen, and two implementations choosing privately is the disagreement
# this module exists to remove. JCS is the choice because all three SDKs already compute
# it for the signing primitive, and because it pins number formatting: a payload
# carrying 1e300 is seven bytes to one renderer and three hundred to another.
#
# It bounds WORK, not storage. The schema's caps bound the schema; nothing bounded the
# payload the schema is applied to, and validation cost is roughly the schema's cost
# multiplied by the elements in the payload — a subschema under ``items`` is counted
# once by MAX_REGISTRATION_SCHEMA_EVALUATIONS and evaluated once per element.
MAX_REGISTRATION_DATA_BYTES = 16384


# The number of members allowed at the TOP LEVEL of a payload. Top level rather than
# recursive, deliberately: nested bulk is already bounded by the byte cap, and a
# recursive count would refuse a small document that merely nests, which a business
# entity legitimately does (an address is an object).
MAX_REGISTRATION_DATA_MEMBERS = 64


# Bounds how deeply a submitted registration_data payload may nest, counting JSON
# containers so a bare ``{}`` is depth 1. Same number and same counting rule as
# MAX_REGISTRATION_SCHEMA_DEPTH, because it is the same question asked of the other
# document.
#
# It exists because without it the ANSWER depended on the reader's runtime rather than on
# the payload. Canonicalising walks the payload recursively, and where that walk runs out
# of stack differs by interpreter version: this port refused a payload past about five
# hundred containers on 3.11 and accepted nine hundred on 3.12, while the other two SDKs
# accepted every depth tried. A static bound checked first turns that into one verdict
# every implementation reaches.
MAX_REGISTRATION_DATA_DEPTH = 32


# The outcome of checking a submitted registration_data payload. Tokens are the Go
# oracle's vocabulary verbatim, which is what the shared vectors record.
#
# "no_verdict" is Go's zero value and is never returned here; it is in the vocabulary
# because the corpus carries the whole vocabulary.
RegistrationDataVerdict = Literal[
    "no_verdict",
    "accepted",
    "too_large",
    "too_many_members",
    "too_deep",
    "uncanonicalizable",
]


def _as_wire_numbers(value: Any) -> Any:
    """Render integers as the doubles the wire will carry.

    ``registration_data`` is a ``google.protobuf.Struct``, whose only numeric type is a
    double, so an ``int`` in a payload is a value this language kept and the wire cannot.
    The other two SDKs never face the question — their decoded numbers are already
    doubles — so without this the same payload measures here and refuses there: the
    canonicalizer rejects any integer outside the 2**53 safe domain, which is exactly
    the range a double cannot represent either.

    Coercing rather than refusing keeps the verdict identical in all three, and it
    models the field honestly: whatever a caller holds, a Struct will carry the double.
    ``bool`` is checked first because it subclasses ``int`` here and must stay a
    boolean.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return float(value)
    if isinstance(value, dict):
        return {k: _as_wire_numbers(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_as_wire_numbers(v) for v in value]
    return value


def _registration_data_depth(data: dict[str, Any] | None) -> int:
    """How many JSON containers the payload nests, counting the payload object itself as
    the first. A scalar is a value, not a container, so ``{"a": "x"}`` nests one — the
    same rule the schema side applies, where the count is of a document's opening braces
    and brackets and nothing else.

    Only containers are pushed, so every entry on the stack is one and the count needs no
    test at the far end. The walk is ITERATIVE: it runs before the depth bound is known
    to hold, so it is the one walk that must survive any input."""
    if data is None:
        return 1
    deepest = 0
    stack: list[tuple[Any, int]] = [(data, 1)]
    while stack:
        node, depth = stack.pop()
        deepest = max(deepest, depth)
        # No need to walk past the bound: the answer is already decided, and a payload
        # deep enough to matter is also deep enough to be expensive to finish walking.
        if depth > MAX_REGISTRATION_DATA_DEPTH:
            return depth
        if isinstance(node, dict):
            children: Any = node.values()
        elif isinstance(node, list):
            children = node
        else:
            continue
        stack.extend((child, depth + 1) for child in children if isinstance(child, (dict, list)))
    return deepest


def _registration_data_bytes(data: dict[str, Any] | None) -> int:
    """The length of the payload's RFC 8785 canonical JSON encoding. A ``None`` payload
    encodes as the empty object rather than as ``null``, so an absent payload and an
    empty one measure the same."""
    return len(rfc8785.dumps(_as_wire_numbers(data if data is not None else {})))


def check_registration_data(data: dict[str, Any] | None) -> RegistrationDataVerdict:
    """Bound a submitted registration_data payload.

    ``data`` is the decoded object. A ``None`` or empty payload is accepted: sending no
    business data is a matter for the published schema's ``required`` list, not for a
    size bound.

    This runs BEFORE :meth:`RegistrationSchema.validate`, for the same reason the
    schema's own size cap runs before the schema is parsed: the bound exists to stop
    work, so it has to precede the work. An Exchange refuses an over-bound payload
    outright — a malformed request rather than a schema failure, so NOT
    REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA, which names non-conformance
    to a published schema and applies only when one is published.
    """
    # Members first: it is a length check, and it bounds the document the canonical
    # encoding below then has to walk.
    if data is not None and len(data) > MAX_REGISTRATION_DATA_MEMBERS:
        return "too_many_members"
    # Depth SECOND, and before anything walks the payload recursively. The check is
    # iterative for that reason: a recursive one would hit the very limit it exists to
    # keep the caller away from, raising while discovering that the payload is too deep.
    if _registration_data_depth(data) > MAX_REGISTRATION_DATA_DEPTH:
        return "too_deep"
    try:
        size = _registration_data_bytes(data)
    except (ValueError, TypeError, OverflowError, RecursionError):
        # A verdict rather than an exception because this face, like the rest of the
        # registration surface, does not throw. Three ways a payload reaches here:
        #
        #   a non-finite number, which JSON cannot represent at all;
        #
        #   an integer too large for a double — OverflowError out of the coercion that
        #   renders integers as the number the wire will carry. The other two SDKs
        #   answer for the equivalent payload rather than raising, and so does this one;
        #
        #   RecursionError, which the depth bound above should now make unreachable: it
        #   stays as a backstop, the same standing as the Go oracle's compile timeout,
        #   which no admitted schema should reach either. It used to be a live path, and
        #   the verdict it produced depended on the INTERPRETER — 3.11 refused a payload
        #   past about five hundred containers and 3.12 accepted nine hundred — which is
        #   why the bound above is a number in the contract rather than whatever this
        #   runtime happens to survive.
        return "uncanonicalizable"
    if size > MAX_REGISTRATION_DATA_BYTES:
        return "too_large"
    return "accepted"
