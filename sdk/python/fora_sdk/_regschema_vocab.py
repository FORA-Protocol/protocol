"""The bounds, the verdict names and the keyword sets of the registration-schema checks.

One place for the values :mod:`fora_sdk.regschema` and the modules it is split into share, so
none of them imports another for a constant.
"""

from __future__ import annotations

from typing import Literal

# The published schema's size cap, measured as the UTF-8 bytes of the data_schema
# member AS SERVED in fora.json — which is why the compile face takes raw bytes
# rather than a decoded document. A re-encoding is a different length than what the
# origin sent, and the cap is defined over what the origin sent.
MAX_REGISTRATION_SCHEMA_BYTES = 16384


# How deeply the schema document may nest, counting JSON containers, so a bare ``{}``
# is depth 1. Deep allOf/$ref chains are the cheapest way to make a compile
# expensive; a real registration schema is three to five levels deep.
MAX_REGISTRATION_SCHEMA_DEPTH = 32


# The number of member failures a refusal may carry — the wire's own bound
# (RegistrationFailure.field_errors declares repeated.max_items = 64), restated so
# the validator never builds a list the contract would reject.
MAX_REGISTRATION_FIELD_ERRORS = 64


# The wire bounds on RegistrationFieldError.path and .error, for the same reason.
MAX_REGISTRATION_FIELD_ERROR_PATH_LEN = 255


MAX_REGISTRATION_FIELD_ERROR_TEXT_LEN = 255


# Bounds the WORK of checking a payload, which the size and depth caps do not:
# ``anyOf`` branches multiply along a reference chain, so a schema can be small and
# shallow and still cost an unbounded amount to evaluate. Cost is linear in this
# count, so the bound is really a time bound expressed as a number a static walk can
# compute and a shared corpus can pin, which a stopwatch cannot.
MAX_REGISTRATION_SCHEMA_EVALUATIONS = 10000


# Bounds how long a $ref chain may be, measured as the longest path of reference hops
# rather than as the number of references a document contains.
#
# A SEPARATE axis from MAX_REGISTRATION_SCHEMA_DEPTH, and the shape that forced it shows
# why: a chain of five hundred definitions, each referring to the next, is three JSON
# containers deep however long it is, so the depth cap never sees it. The evaluation cap
# does not see it either — a flat chain costs one evaluation per link.
#
# What it bounds is the RECURSION a validator does while resolving that chain. This
# module's own cost walk follows references iteratively and does not care, but the
# library it hands an accepted schema to does not, and it exhausted the interpreter stack
# at 495 links — raising out of a face documented as returning a verdict, on a document
# every SDK had just called valid. The bound stops the document being published rather
# than asking three libraries to survive it.
MAX_REGISTRATION_SCHEMA_REF_HOPS = 100


# NOTE on wall-clock bounds. The Go oracle carries a compile timeout, which it can
# enforce because its runtime preempts. This port carries none, deliberately: a
# CPU-bound spin holds the interpreter, a worker thread cannot be cancelled, and a
# signal-based alarm works only on the main thread of the main interpreter — which is
# not where a server validates. A control that cannot preempt the work it names is not
# a control. What bounds this port is entirely static and identical in all three
# languages: the size, depth and evaluation caps, and the pattern alphabet, which
# refuses the nested quantifiers that make backtracking catastrophic in the first
# place. Go's timeout is a language-local backstop, not part of the accepted/refused
# contract, and no admitted schema should ever reach it.

# The only $schema value a published data_schema may name. A document naming none is
# read as this dialect; one naming another is refused rather than validated under
# semantics its author did not intend.
REGISTRATION_SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"


# SchemaVerdict is the outcome of compiling a published data_schema. The tokens are
# the Go ``SchemaVerdict.String()`` vocabulary verbatim, which is what the shared
# vectors record — a Literal rather than an Enum, matching the sibling
# ``AudienceVerdict``, so a replay compares the same word rather than an ordinal
# whose meaning depends on declaration order.
#
# "no_verdict" is Go's zero value and is never returned by either language; it is in
# the vocabulary because the corpus carries the whole vocabulary.
SchemaVerdict = Literal[
    "no_verdict",
    "accepted",
    "malformed",
    "wrong_dialect",
    "remote_ref",
    "too_large",
    "too_deep",
    "unsafe_pattern",
    "too_complex",
    "ref_cycle",
    "ref_chain_too_long",
    "compile_timeout",
    "uncompilable",
    "not_published",
]


# Keywords whose value is arbitrary JSON DATA rather than a subschema. Their
# contents are never read as keywords, so a ``const`` carrying a "$ref" member is a
# value a payload may equal rather than a reference to resolve. Their nesting is
# still bounded, by the lexical depth scan over the raw bytes.
_NON_SCHEMA_KEYWORDS = frozenset({"const", "default", "enum", "examples"})


# Keywords that map NAMES to subschemas. Their child keys are property or definition
# names rather than keywords: ``{"properties": {"$ref": {...}}}`` declares a property
# called "$ref", not a reference.
_SCHEMA_MAP_KEYWORDS = frozenset(
    {"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"}
)


_REFERENCE_KEYWORDS = ("$ref", "$dynamicRef", "$recursiveRef")


_POINTER_ESCAPES = ((("~"), "~0"), ("/", "~1"))
