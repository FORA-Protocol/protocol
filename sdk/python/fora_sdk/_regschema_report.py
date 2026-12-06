"""How a schema failure is told to the caller: the paths, the clamped texts and the fixed
wording of a refusal.

Split from :mod:`fora_sdk.regschema`.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from fora_sdk._regschema_pattern import _authored_pattern_source
from fora_sdk._regschema_vocab import (
    _POINTER_ESCAPES,
    MAX_REGISTRATION_FIELD_ERROR_PATH_LEN,
    MAX_REGISTRATION_FIELD_ERROR_TEXT_LEN,
)

if TYPE_CHECKING:
    import jsonschema


def _json_pointer(tokens: Any) -> str:
    """Render an instance location as an RFC 6901 pointer. The empty location is the
    empty pointer, which addresses registration_data itself — how a whole-object
    failure that belongs to no single member is reported."""
    out = []
    for token in tokens:
        text = str(token)
        for char, escape in _POINTER_ESCAPES:
            text = text.replace(char, escape)
        out.append("/" + text)
    return "".join(out)


def _clamp_pointer(pointer: str) -> str:
    """Keep a pointer inside the wire's length bound WITHOUT truncating it. A
    pointer cut mid-token addresses a different member — or none — so an over-long
    one degrades to the longest ANCESTOR that fits."""
    if len(pointer) <= MAX_REGISTRATION_FIELD_ERROR_PATH_LEN:
        return pointer
    for i in range(len(pointer) - 1, 0, -1):
        if pointer[i] == "/" and i <= MAX_REGISTRATION_FIELD_ERROR_PATH_LEN:
            return pointer[:i]
    return ""


def _clamp_text(text: str) -> str:
    """Keep the constraint text inside the wire's bound. The field also has a
    minimum of one character, so an empty description becomes a generic one rather
    than a message the contract would reject."""
    if not text:
        return "does not conform to the published schema"
    return text[:MAX_REGISTRATION_FIELD_ERROR_TEXT_LEN]


def _describe(error: jsonschema.ValidationError) -> tuple[str, str]:
    """Turn a failure into ``(keyword, constraint text)``.

    It reads ONLY the constraint side. The library's own ``error.message`` is never
    used, because it quotes the offending value — «'DE12345' does not match
    '^[A-Z]{2}[0-9]+$'» — and the wire contract forbids a refusal from carrying the
    submitted value back out.
    """
    keyword = str(error.validator) if error.validator is not None else "schema"
    if keyword == "required":
        # jsonschema reports one missing property per error; the name comes off the
        # SCHEMA's required list, not off the payload.
        missing = _missing_properties(error)
        return keyword, ("required: " + ", ".join(missing)) if missing else "required"
    if keyword == "type":
        want = error.validator_value
        wanted = want if isinstance(want, list) else [want]
        return keyword, "must be of type " + " or ".join(str(w) for w in wanted)
    if keyword == "pattern":
        # The AUTHOR's pattern, not this port's corrected copy: an operator reading a
        # refusal should see the regex their Exchange published.
        return keyword, f"pattern: {_authored_pattern_source(str(error.validator_value))}"
    if keyword in _BOUND_KEYWORDS:
        # The bound comes off the schema, so naming it leaks nothing and is the one
        # piece of detail that makes a refusal actionable.
        return keyword, f"{keyword}: {error.validator_value}"
    fixed = _FIXED_TEXT.get(keyword)
    if fixed is not None:
        return keyword, fixed
    # Anything the table does not name still reports the keyword that failed, which
    # is enough to act on and carries nothing off the payload by construction.
    return keyword, f"does not satisfy {keyword}"


# Keywords whose constraint is a single schema-side bound worth stating verbatim.
_BOUND_KEYWORDS = frozenset(
    {
        "exclusiveMaximum",
        "exclusiveMinimum",
        "maxContains",
        "maxItems",
        "maxLength",
        "maxProperties",
        "maximum",
        "minContains",
        "minItems",
        "minLength",
        "minProperties",
        "minimum",
        "multipleOf",
        "pattern",
    }
)


# Keywords whose constraint has no short value-free rendering, so the text names the
# rule instead. `enum` and `const` deliberately omit the allowed values: they come
# off the schema and would be safe, but they can be long and are not needed to act.
# `additionalProperties` omits the offending member NAMES, which come off the payload
# — a member name an operator chose is as much their data as its value.
_FIXED_TEXT = MappingProxyType(
    {
        "additionalProperties": "additional properties are not allowed",
        "allOf": "must match every branch of allOf",
        "anyOf": "must match at least one branch of anyOf",
        "const": "must equal the value the schema fixes",
        "contains": "must contain a matching item",
        "dependentRequired": "dependentRequired",
        "enum": "must be one of the values the schema enumerates",
        "not": "must not match the schema under not",
        "oneOf": "must match exactly one branch of oneOf",
        "propertyNames": "property name does not match propertyNames",
        "uniqueItems": "items must be unique",
    }
)


def _missing_properties(error: jsonschema.ValidationError) -> list[str]:
    """The member names a ``required`` failure names, read from STRUCTURED data.

    This library states them only inside ``error.message``, which is the one place
    this module refuses to read — not merely for the leakage rule (a required
    failure's message names a member the SCHEMA demands, so it would be safe) but
    because the message is not parseable: it renders the name with ``repr``, which
    switches to double quotes when the name itself contains an apostrophe, so a
    member called ``o'brien`` silently dropped out of the refusal and the operator was
    told only that something was required.

    The set difference is exact and needs no parsing. It also renders the whole set at
    once, matching the Go oracle, which reports every missing member in one entry.
    """
    required = error.validator_value
    instance = error.instance
    if not isinstance(required, list) or not isinstance(instance, dict):
        return []
    return sorted(str(name) for name in required if name not in instance)
