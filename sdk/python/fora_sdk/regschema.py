"""Safe validation of a published registration schema — Python port of the sdk/go
oracle (``helpers/regschema.go``).

An Exchange MAY publish ``AccountRegistration.data_schema`` in its ``fora.json``: a
JSON Schema describing the ``RegisterRequest.registration_data`` it expects. Two
parties read that schema and MUST agree — the Exchange enforcing it on the way in,
and a client pre-checking a payload before it signs and sends one. A payload that
passes one and fails the other is the failure this module exists to remove, so the
rules live in the SDK once rather than in each consumer's choice of library.

The client's copy is the harder half: it arrives out of a THIRD PARTY's manifest,
which makes a schema an attacker-influenced input reached before any signature is
checked. Hence: no reference is resolved outside the document, the dialect is
pinned to draft 2020-12, and size, depth and the ``pattern`` alphabet are bounded.
The pattern rule is not only about backtracking — see ``is_safe_schema_pattern``.

Pure: bytes in, verdict out, no IO and no state. Byte-parity-guarded against the Go
oracle by the shared vectors at
``sdk/go/helpers/testdata/registration-schema-vectors.json``.
"""

from __future__ import annotations

import codecs
import json
from typing import Any, cast

import jsonschema
import referencing.exceptions
from referencing import Registry

from fora_sdk._jsondepth import _raw_nesting_depth
from fora_sdk.refusal import RefusalError
from fora_sdk._regschema_cost import _check_evaluation_cost
from fora_sdk._regschema_data import (
    MAX_REGISTRATION_DATA_BYTES,
    MAX_REGISTRATION_DATA_DEPTH,
    MAX_REGISTRATION_DATA_MEMBERS,
    RegistrationDataVerdict,
    check_registration_data,
)
from fora_sdk._regschema_pattern import _corrected_pattern_source, is_safe_schema_pattern
from fora_sdk._regschema_report import _clamp_pointer, _clamp_text, _describe, _json_pointer
from fora_sdk._regschema_vocab import (
    _NON_SCHEMA_KEYWORDS,
    _REFERENCE_KEYWORDS,
    _SCHEMA_MAP_KEYWORDS,
    MAX_REGISTRATION_FIELD_ERROR_PATH_LEN,
    MAX_REGISTRATION_FIELD_ERROR_TEXT_LEN,
    MAX_REGISTRATION_FIELD_ERRORS,
    MAX_REGISTRATION_SCHEMA_BYTES,
    MAX_REGISTRATION_SCHEMA_DEPTH,
    MAX_REGISTRATION_SCHEMA_EVALUATIONS,
    MAX_REGISTRATION_SCHEMA_REF_HOPS,
    REGISTRATION_SCHEMA_DIALECT,
    SchemaVerdict,
)

__all__ = [
    "MAX_REGISTRATION_DATA_BYTES",
    "MAX_REGISTRATION_DATA_DEPTH",
    "MAX_REGISTRATION_DATA_MEMBERS",
    "MAX_REGISTRATION_FIELD_ERRORS",
    "MAX_REGISTRATION_FIELD_ERROR_PATH_LEN",
    "MAX_REGISTRATION_FIELD_ERROR_TEXT_LEN",
    "MAX_REGISTRATION_SCHEMA_BYTES",
    "MAX_REGISTRATION_SCHEMA_DEPTH",
    "MAX_REGISTRATION_SCHEMA_EVALUATIONS",
    "MAX_REGISTRATION_SCHEMA_REF_HOPS",
    "REGISTRATION_SCHEMA_DIALECT",
    "RegistrationDataVerdict",
    "RegistrationSchema",
    "SchemaVerdict",
    "check_registration_data",
    "compile_registration_schema",
    "is_safe_schema_pattern",
]


_JSON_WHITESPACE = frozenset(b" \t\r\n")


def _is_json_blank(raw: bytes) -> bool:
    """Whether ``raw`` carries nothing but JSON whitespace, which is what "this
    Exchange publishes no data_schema" looks like in bytes.

    The definition is RFC 8259's and nothing wider: space, tab, carriage return and
    line feed. It is deliberately NOT each language's idea of whitespace, because that
    is three different sets — Go's ``unicode.IsSpace`` takes U+00A0 and U+3000, this
    port's ``bytes.strip()`` takes neither, and JavaScript's ``String.trim`` takes both
    plus a leading byte order mark. This gate decides the ENFORCEMENT SWITCH: reading a
    document as blank means reading it as "no schema published", which turns validation
    off. So it has to be the same question in all three, asked over the bytes AS SERVED
    rather than over a decoded string — decoding is itself where one of those
    disagreements lives, and a mark or an ill-formed byte must survive to reach the rule
    that refuses it.
    """
    return all(b in _JSON_WHITESPACE for b in raw)


def _refuse_json_constant(token: str) -> Any:
    """Reject the JavaScript-only numeric literals. RFC 8259 §6 excludes Infinity and
    NaN from the JSON grammar; this parser admits them unless told otherwise."""
    msg = f"{token} is not a JSON value"
    raise ValueError(msg)


def _correct_regexes(node: Any) -> Any:
    """Return a copy of the document with every regex-valued position corrected.

    The walk mirrors ``_scan`` exactly, and for the same reasons: a ``const`` holds
    DATA whose contents are never read as keywords, and ``properties``/``$defs`` map
    NAMES to subschemas, so a property literally called "pattern" is a property name
    and not a regex.
    """
    if isinstance(node, list):
        return [_correct_regexes(item) for item in node]
    if not isinstance(node, dict):
        return node
    out: dict[str, Any] = {}
    for key, child in node.items():
        if key in _NON_SCHEMA_KEYWORDS:
            out[key] = child
        elif key == "pattern" and isinstance(child, str):
            out[key] = _corrected_pattern_source(child)
        elif key == "patternProperties" and isinstance(child, dict):
            # The regexes are the KEYS here, which is why overriding the `pattern`
            # keyword never reached them.
            out[key] = {_corrected_pattern_source(k): _correct_regexes(v) for k, v in child.items()}
        elif key in _SCHEMA_MAP_KEYWORDS and isinstance(child, dict):
            out[key] = {name: _correct_regexes(sub) for name, sub in child.items()}
        else:
            out[key] = _correct_regexes(child)
    return out


def _is_dialect(value: str) -> bool:
    """The 2020-12 identifier in the two spellings that name the same dialect."""
    return value in (REGISTRATION_SCHEMA_DIALECT, REGISTRATION_SCHEMA_DIALECT + "#")


def _check_keywords(obj: dict[str, Any]) -> SchemaVerdict:
    """Per-object rules, in the fixed order a document breaking two must answer."""
    schema_id = obj.get("$schema")
    if isinstance(schema_id, str) and not _is_dialect(schema_id):
        return "wrong_dialect"
    for keyword in _REFERENCE_KEYWORDS:
        ref = obj.get(keyword)
        # A same-document reference starts at the document root ("#/$defs/x") or at
        # an anchor in it ("#name"). Anything else names a resource this document
        # does not carry, and resolving it is the fetch the contract forbids.
        if isinstance(ref, str) and not ref.startswith("#"):
            return "remote_ref"
    pattern = obj.get("pattern")
    if isinstance(pattern, str) and not is_safe_schema_pattern(pattern):
        return "unsafe_pattern"
    # patternProperties states its regexes as KEYS, so they are checked here rather
    # than by the generic pattern branch above.
    pattern_properties = obj.get("patternProperties")
    if isinstance(pattern_properties, dict):
        for key in sorted(pattern_properties):
            if not is_safe_schema_pattern(key):
                return "unsafe_pattern"
    return "accepted"


# JSON structural bytes, named so the lexical scan below reads as JSON rather than
# as arithmetic.
def _scan_schema_map(child: Any) -> SchemaVerdict:
    """Walk a keyword whose child object maps NAMES to subschemas. The child's keys
    are property or definition names, never keywords, so only its values are read as
    schemas."""
    if not isinstance(child, dict):
        # Not the shape the keyword takes; walk it generically rather than guess. An
        # invalid schema is the compiler's to reject.
        return _scan(child)
    for name in sorted(child):
        verdict = _scan(child[name])
        if verdict != "accepted":
            return verdict
    return "accepted"


def _scan(node: Any) -> SchemaVerdict:
    """Walk the decoded document once, enforcing the dialect, reference and pattern
    rules. Depth is NOT its business — ``_raw_nesting_depth`` owns that bound and has
    already run, which is what lets this walk recurse freely. The first failure
    decides."""
    if isinstance(node, dict):
        verdict = _check_keywords(node)
        if verdict != "accepted":
            return verdict
        # Sorted so a document with two faults answers the same way on every run and
        # in every language.
        for key in sorted(node):
            # A non-schema keyword's value is DATA. Its contents are not read as
            # keywords at all, so a ``const`` carrying a "$ref" member is a value a
            # payload may equal rather than a reference to resolve.
            if key in _NON_SCHEMA_KEYWORDS:
                continue
            child = node[key]
            verdict = _scan_schema_map(child) if key in _SCHEMA_MAP_KEYWORDS else _scan(child)
            if verdict != "accepted":
                return verdict
    elif isinstance(node, list):
        for item in node:
            verdict = _scan(item)
            if verdict != "accepted":
                return verdict
    return "accepted"


class RegistrationSchema:
    """A compiled, accepted data_schema. Immutable and safe to share, so a server
    compiles the operator's schema once at start-up and a client caches one per
    Exchange."""

    __slots__ = ("_validator",)

    def __init__(self, validator: jsonschema.protocols.Validator) -> None:
        self._validator = validator

    def validate(self, data: dict[str, Any] | None) -> list[dict[str, str]]:
        """Check a registration_data payload and name what failed.

        An empty list means the payload conforms. Each entry is a
        ``{"path", "error"}`` mapping ready for ``registration_failure_detail``:
        ``path`` an RFC 6901 pointer relative to registration_data (``""`` addresses
        the whole object), ``error`` the violated CONSTRAINT and never the submitted
        value.

        The order is deterministic — entries are deduplicated by pointer and keyword,
        then sorted by both, before the list is capped. Three validators walk a
        failing document in three different orders, so an unsorted list is one no
        shared corpus could pin.
        """
        return [
            {"path": path, "error": _clamp_text(text)}
            for path, _keyword, text in self.violations(data)
        ]

    def check(self, data: dict[str, Any] | None) -> None:
        """Return when ``data`` conforms; otherwise raise a :class:`~fora_sdk.RefusalError`
        with the token ``invalid_registration_data`` that counts the constraints it breaks.
        :meth:`validate` names them."""
        failures = self.validate(data)
        if failures:
            msg = f"registration_data breaks {len(failures)} constraint(s) of the data_schema"
            raise RefusalError("invalid_registration_data", msg)

    def violations(self, data: dict[str, Any] | None) -> list[tuple[str, str, str]]:
        """The whole answer as ``(pointer, keyword, text)`` triples.

        ``validate`` narrows this to the wire's two-field shape; the parity suite
        reads it whole, because the corpus pins the KEYWORD — the same word in every
        JSON Schema library — while ``error`` wording is validator-defined by
        contract and deliberately not pinned.
        """
        instance: Any = {} if data is None else data
        flat: list[tuple[str, str, str]] = []
        seen: dict[tuple[str, str], int] = {}

        def walk(error: jsonschema.ValidationError) -> None:
            if error.context:
                for cause in error.context:
                    walk(cause)
                return
            keyword, text = _describe(error)
            pointer = _clamp_pointer(_json_pointer(error.absolute_path))
            key = (pointer, keyword)
            at = seen.get(key)
            if at is not None:
                # Where a key repeats, the lexicographically smallest text wins, so
                # the prose does not depend on which duplicate was walked first.
                if text < flat[at][2]:
                    flat[at] = (pointer, keyword, text)
                return
            seen[key] = len(flat)
            flat.append((pointer, keyword, text))

        for error in self._validator.iter_errors(instance):
            walk(error)
        flat.sort(key=lambda entry: (entry[0], entry[1]))
        return flat[:MAX_REGISTRATION_FIELD_ERRORS]


# The stock 2020-12 validator. It needs no keyword overrides because the correction
# lives in the schema SOURCE — see _correct_regexes. An earlier version extended the
# `pattern` keyword instead, which reached `pattern` and `propertyNames` and missed
# `patternProperties` keys and the two matched-key scans behind `additionalProperties`
# and `unevaluatedProperties`. Correcting the source reaches every place this library
# compiles a regex, including any a future release adds.
_ForaValidator = jsonschema.Draft202012Validator


def _refuse_retrieve(uri: str) -> Any:
    """The SSRF backstop. Every reference that reaches here has already escaped the
    scan, so the only correct answer is to refuse — never to dial."""
    raise referencing.exceptions.Unretrievable(uri)


# An empty registry that refuses to fetch. Without it this library's default registry
# will resolve an http:// reference by making the request, which is precisely the
# fetch the contract forbids; the scan is the rule, and this is the layer beneath it.
_REFUSING_REGISTRY = cast("Any", Registry)(retrieve=_refuse_retrieve)  # checkers miss retrieve


def _preparse_refusal(raw: bytes) -> SchemaVerdict | None:
    """The bounds that hold over the raw bytes, in the order they apply, or ``None``."""
    if _is_json_blank(raw):
        # Nothing to compile is its own answer, not a malformed document: an Exchange
        # that publishes no data_schema is the contract's ordinary case.
        return "not_published"
    if len(raw) > MAX_REGISTRATION_SCHEMA_BYTES:
        return "too_large"
    # The ENCODING, still on the raw bytes, because every rule below is stated over a
    # document and this decides WHICH document that is. RFC 8259 forbids adding a byte
    # order mark and lets a parser ignore one, so both policies conform and the choice
    # had to be made once for all three SDKs: ``json.loads`` strips it from bytes and
    # JavaScript's TextDecoder strips it by default, while Go's parser does not, so the
    # same document compiled in two SDKs and was malformed in the third. It is refused
    # — a stripped mark would make the size cap above count three bytes the schema does
    # not contain, and a mark is only valid at the start of a JSON text, never inside
    # the fora.json member this schema lives in.
    if raw.startswith(codecs.BOM_UTF8):
        return "malformed"
    if _raw_nesting_depth(raw) > MAX_REGISTRATION_SCHEMA_DEPTH:
        return "too_deep"
    return None


def _decode(raw: bytes) -> tuple[Any, SchemaVerdict]:
    """The pre-parse gauntlet: the two bounds that must hold BEFORE a parser sees the
    document, then the parse, then the top-level shape.

    Size first, on the bytes as served: an oversized document must not be decoded to
    find out that it was oversized.

    Depth second, and still on the raw bytes — before the document is handed to a
    JSON parser rather than after. Every parser across the three SDKs descends
    recursively, and this one aborts on a deeply nested document in a way that is not
    a verdict at all: ``json.loads`` raises ``RecursionError``, which is not the
    exception a malformed document raises. A depth check placed after the parse would
    therefore be reached only for documents harmless enough to parse — precisely the
    ones it is not needed for. Lexical counting needs no recursion.
    """
    # BYTES, checked at runtime rather than trusted from the annotation. Both bounds
    # below are defined over UTF-8 bytes, and Python will happily run them against a
    # ``str``: ``len`` then counts characters against a byte cap, and the depth scan
    # compares integer byte values against one-character strings, so every comparison
    # is False and it returns 0 — the gate does not weaken, it disappears. A caller
    # holding a decoded manifest reaches for ``json.dumps``, which returns ``str``, so
    # this is the natural mistake rather than an exotic one. Refusing it loudly is the
    # only safe answer; silently validating a schema neither cap was applied to is not.
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        msg = (
            "compile_registration_schema takes the schema's UTF-8 BYTES as served, "
            f"not {type(raw).__name__} — the size and depth caps are defined over bytes "
            "and cannot be applied to a decoded string. Encode it first."
        )
        raise TypeError(msg)
    raw = bytes(raw)
    refusal = _preparse_refusal(raw)
    if refusal is not None:
        return None, refusal
    try:
        # parse_constant refuses NaN, Infinity and -Infinity. RFC 8259 excludes them
        # from the grammar, but this parser accepts all three as an extension, so
        # without it a document Go and TypeScript both call malformed compiled here.
        doc = json.loads(raw, parse_constant=_refuse_json_constant)
    except (ValueError, UnicodeDecodeError):
        return None, "malformed"
    # A JSON OBJECT and nothing else. 2020-12 admits a bare boolean as a schema, but
    # data_schema is a google.protobuf.Struct, which carries an object — so a boolean
    # cannot reach this face over the wire at all, and admitting one would pin
    # behaviour for a document the contract has no way to transport.
    if not isinstance(doc, dict):
        return None, "malformed"
    return doc, "accepted"


def compile_registration_schema(raw: bytes) -> tuple[RegistrationSchema | None, SchemaVerdict]:
    """Check a published data_schema against every rule and compile it.

    ``raw`` is the schema AS SERVED — the exact UTF-8 bytes of the data_schema member
    in fora.json — because MAX_REGISTRATION_SCHEMA_BYTES is defined over those bytes.

    The schema is non-None only on ``ACCEPTED``. There is no exception: every way
    this can fail is a property of the schema, and both callers need to know WHICH.
    They read the same refusal differently, and that difference is the contract. A
    CLIENT pre-checking a payload treats any non-accepted verdict as "do not
    pre-check" and sends anyway — the Exchange's enforcement is the deciding one, and
    a client that refused here would block a payload the Exchange would have taken.
    An EXCHANGE compiling its OWN configured schema treats the same verdict as an
    operator misconfiguration, and must not advertise a schema it cannot enforce.
    """
    doc, verdict = _decode(raw)
    if verdict != "accepted":
        return None, verdict
    verdict = _scan(doc)
    if verdict != "accepted":
        return None, verdict
    # The work bound, still before the library is involved. This is also where a
    # reference cycle and a same-document reference that resolves to nothing are
    # found, because counting the cost means following every reference to its target.
    verdict = _check_evaluation_cost(doc)
    if verdict != "accepted":
        return None, verdict

    validator_cls = _ForaValidator
    try:
        # check_schema is the metaschema pass; without it an invalid document is only
        # discovered when a payload happens to reach the broken keyword. It runs on the
        # document AS PUBLISHED — the corrected copy below is this port's private
        # business and must not be what the author's schema is judged against.
        validator_cls.check_schema(doc)
    except jsonschema.exceptions.SchemaError:
        return None, "uncompilable"
    # Every regex in the document, rewritten to mean here what it means in the other
    # two SDKs. This happens AFTER the metaschema pass and after every rule above, so
    # what is scanned, bounded and validated as a schema is always the published
    # document; only the copy handed to the matcher carries the correction.
    corrected = _correct_regexes(doc)
    # No format_checker is passed, deliberately: format, contentEncoding and
    # contentMediaType stay ANNOTATIONS, never assertions. The three languages'
    # libraries default differently, so leaving this to a default would make the same
    # document conform in one SDK and not in another.
    return RegistrationSchema(validator_cls(corrected, registry=_REFUSING_REGISTRY)), "accepted"
