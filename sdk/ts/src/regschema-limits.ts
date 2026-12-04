// The bounds and the verdict vocabulary of registration-schema validation (see regschema.ts).

/**
 * maxRegistrationSchemaBytes is the published schema's size cap, measured as the
 * UTF-8 bytes of the data_schema member AS SERVED in fora.json — which is why the
 * compile face takes raw bytes rather than a decoded document. A re-encoding is a
 * different length than what the origin sent, and the cap is defined over what the
 * origin sent.
 */
export const maxRegistrationSchemaBytes = 16384;

/**
 * maxRegistrationSchemaDepth bounds how deeply the schema document may nest. It
 * counts JSON containers, so a bare `{}` is depth 1. Deep allOf/$ref chains are
 * the cheapest way to make a compile expensive, and a real registration schema is
 * three to five levels deep.
 */
export const maxRegistrationSchemaDepth = 32;

/**
 * maxRegistrationFieldErrors is the number of member failures a refusal may carry
 * — the wire's own bound (RegistrationFailure.field_errors declares
 * repeated.max_items = 64), restated so the validator never builds a list the
 * contract would reject.
 */
export const maxRegistrationFieldErrors = 64;

/** The wire bounds on RegistrationFieldError.path and .error. */
export const maxRegistrationFieldErrorPathLen = 255;

export const maxRegistrationFieldErrorTextLen = 255;

/**
 * registrationSchemaDialect is the only $schema value a published data_schema may
 * name. A document that names none is read as this dialect; one that names another
 * is refused rather than validated under semantics its author did not intend.
 */
export const registrationSchemaDialect = "https://json-schema.org/draft/2020-12/schema";

/**
 * maxRegistrationSchemaEvaluations bounds the WORK of checking a payload, which the
 * size and depth caps do not: `anyOf` branches multiply along a reference chain, so a
 * schema can be small and shallow and still cost an unbounded amount to evaluate.
 * Cost is linear in this count, so the bound is really a time bound expressed as a
 * number a static walk can compute and a shared corpus can pin, which a stopwatch
 * cannot.
 */
export const maxRegistrationSchemaEvaluations = 10000;

/**
 * maxRegistrationSchemaRefHops bounds how long a `$ref` chain may be, measured as the
 * longest path of reference hops rather than as the number of references a document
 * contains.
 *
 * A SEPARATE axis from maxRegistrationSchemaDepth, and the shape that forced it shows
 * why: a chain of five hundred definitions, each referring to the next, is three JSON
 * containers deep however long it is, so the depth cap never sees it. The evaluation cap
 * does not see it either — a flat chain costs one evaluation per link.
 *
 * What it bounds is the RECURSION a validator does while resolving that chain. The cost
 * walk here does not care, but the libraries the three SDKs hand an accepted schema to
 * do, and one of them exhausted its interpreter stack at 495 links — raising out of a
 * face documented as returning a verdict, on a document every SDK had just called valid.
 */
export const maxRegistrationSchemaRefHops = 100;

// NOTE on wall-clock bounds. The Go oracle carries a compile timeout, which it can
// enforce because its runtime preempts. This port carries none, deliberately: a
// CPU-bound spin blocks the event loop, so a timer never runs until the work it was
// meant to interrupt has finished. A control that cannot preempt the work it names is
// not a control. What bounds this port is entirely static and identical in all three
// languages: the size, depth and evaluation caps, and the pattern alphabet, which
// refuses the nested quantifiers that make backtracking catastrophic in the first
// place.

/**
 * SchemaVerdict is the outcome of compiling a published data_schema. The tokens
 * are the Go `SchemaVerdict.String()` vocabulary verbatim, which is what the
 * shared vectors record — a union of string literals rather than a numeric enum,
 * matching the sibling AudienceVerdict.
 *
 * "no_verdict" is Go's zero value and is never returned here; it is in the
 * vocabulary because the corpus carries the whole vocabulary.
 */
export const schemaVerdicts = [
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
] as const;

export type SchemaVerdict = (typeof schemaVerdicts)[number];
