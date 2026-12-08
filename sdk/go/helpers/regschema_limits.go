package helpers

import "time"

// MaxRegistrationSchemaBytes is the published schema's size cap, measured as the
// UTF-8 bytes of the data_schema member AS SERVED in fora.json — which is why the
// compile face takes raw bytes rather than a decoded document. A re-encoding is a
// different length than what the origin sent, and the cap is defined over what the
// origin sent.
const MaxRegistrationSchemaBytes = 16384

// MaxRegistrationSchemaDepth bounds how deeply the schema document may nest. It
// counts JSON containers, so a bare `{}` is depth 1. Deep allOf/$ref chains are the
// cheapest way to make a compile expensive, and a registration schema describing a
// business entity is three to five levels deep in practice.
const MaxRegistrationSchemaDepth = 32

// MaxRegistrationFieldErrors is the number of member failures a refusal may carry.
// It is the wire's own bound — RegistrationFailure.field_errors declares
// repeated.max_items = 64 — restated here so the validator never builds a list the
// contract would reject. A conformance guard reads both and fails if they part.
const MaxRegistrationFieldErrors = 64

// MaxRegistrationFieldErrorPathLen and MaxRegistrationFieldErrorTextLen are the
// wire bounds on RegistrationFieldError.path and .error. Same reason as above: the
// validator clamps to them so its output is always a message the contract accepts.
const (
	MaxRegistrationFieldErrorPathLen = 255
	MaxRegistrationFieldErrorTextLen = 255
)

// MaxRegistrationSchemaEvaluations bounds the WORK of checking a payload, which the
// size and depth caps do not. `anyOf` branches multiply along a reference chain, so a
// schema can be small and shallow and still cost an unbounded amount to evaluate: a
// 1,675-byte document five levels deep measures 16.7 million evaluations and takes
// 27 seconds against a two-member payload. Cost is linear in this count at roughly
// 1.5µs per evaluation, so the bound is really a time bound — about 15ms — expressed
// as a number a static walk can compute and a shared corpus can pin, which a
// stopwatch cannot. A registration schema describing a business entity measures a few
// dozen, so the headroom is several hundredfold.
const MaxRegistrationSchemaEvaluations = 10000

// MaxRegistrationSchemaRefHops bounds how long a $ref chain may be, measured as the
// longest path of reference hops rather than as the number of references a document
// contains.
//
// It is a SEPARATE axis from MaxRegistrationSchemaDepth, and the shape that forced it
// shows why: a chain of five hundred definitions, each referring to the next, is three
// JSON containers deep however long it is, so the depth cap never sees it. The
// evaluation cap does not see it either — a flat chain costs one evaluation per link,
// so five hundred links is five hundred against a bound of ten thousand.
//
// What it bounds is the RECURSION every validator does while resolving that chain — this
// package's own cost walk included, which is why that walk refuses a chain already past
// the bound rather than following it to the end. The libraries the three SDKs hand an
// accepted schema to have no such guard, and one of them exhausted
// its interpreter stack at 495 links — throwing out of a face documented as returning a
// verdict, on a document every SDK had just called valid. A bound in the contract is
// what stops that, because it stops the document being published rather than asking
// three libraries to survive it.
//
// 100 is far above use and far below harm: a realistic registration schema chains one
// or two references, the deepest chain in an accepted conformance vector is eleven, and
// the crash needs about five hundred.
const MaxRegistrationSchemaRefHops = 100

// RegistrationSchemaCompileTimeout bounds the OTHER phase. Compiling is cheap in
// every shape measured (single-digit to tens of milliseconds across the three
// languages), and the evaluation cap above does not bound it at all: compilation
// spends its time in regex compilation, reference resolution, and — in the
// TypeScript port — generating and evaluating JavaScript source. A phase left
// unbounded because a different phase's bound happens to be tighter today is not
// bounded. Generous on purpose: it is a backstop against a shape nobody predicted,
// not a performance budget.
const RegistrationSchemaCompileTimeout = 2 * time.Second

// RegistrationSchemaDialect is the only $schema value a published data_schema may
// name. A document that names none is read as this dialect; one that names another
// is refused rather than validated under semantics its author did not intend.
const RegistrationSchemaDialect = "https://json-schema.org/draft/2020-12/schema"

// utf8BOM is the UTF-8 encoding of U+FEFF, refused at the head of a schema.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}
