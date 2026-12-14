// proto-schema reads the compiler's descriptor (gen/descriptor.binpb, emitted by
// `buf build`) and exposes the schema the docs need: enum values + their proto
// comments (the canonical table descriptions), message field tables and service
// RPC tables (same — values + comments, so the reference page is GENERATED, not
// hand-typed), each message's, enum's and service's own leading comment, the vocabulary axes (the (fora.v1.vocab)/(fora.v1.vocab_enum)
// custom options), and the set of resolvable symbols for autolinking.
//
// It reads the descriptor as *data* via @bufbuild/protobuf — it is NOT the generated
// gen/ts runtime (which lacks protovalidate and strips comments), so that library's
// incompleteness never enters the docs. Comments come from SourceCodeInfo; custom
// options via the registry's getExtension (the vocab extensions are defined in the
// descriptor itself). No regex on .proto source, no hand-rolled wire decoding.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createFileRegistry, fromBinary, getExtension } from "@bufbuild/protobuf";
import { FileDescriptorSetSchema } from "@bufbuild/protobuf/wkt";

const DESCRIPTOR = new URL("../../gen/descriptor.binpb", import.meta.url);

// Field numbers from google/protobuf/descriptor.proto — used to address elements in
// SourceCodeInfo.location[].path (how protobuf attaches comments to elements).
const F_MESSAGE = 4,
	F_ENUM = 5,
	F_SERVICE = 6; // in FileDescriptorProto
const M_FIELD = 2,
	M_NESTED = 3,
	M_ENUM = 4; // in DescriptorProto
const E_VALUE = 2; // in EnumDescriptorProto
const S_METHOD = 2; // in ServiceDescriptorProto

// FieldDescriptorProto.type / .label numeric values (google/protobuf/descriptor.proto).
const TYPE_MESSAGE = 11,
	TYPE_ENUM = 14;
const LABEL_REPEATED = 3;
/** @type {Record<number, string>} */
const SCALAR = {
	1: "double",
	2: "float",
	3: "int64",
	4: "uint64",
	5: "int32",
	6: "fixed64",
	7: "fixed32",
	8: "bool",
	9: "string",
	12: "bytes",
	13: "uint32",
	15: "sfixed32",
	16: "sfixed64",
	17: "sint32",
	18: "sint64",
};

/**
 * @typedef {import("@bufbuild/protobuf/wkt").FileDescriptorProto} FileProto
 * @typedef {import("@bufbuild/protobuf/wkt").DescriptorProto} MessageProto
 * @typedef {import("@bufbuild/protobuf/wkt").EnumDescriptorProto} EnumProto
 * @typedef {import("@bufbuild/protobuf/wkt").FieldDescriptorProto} FieldProto
 * @typedef {{ value: string, full: string, number: number, doc: string }} EnumValueDoc
 * @typedef {{ field: string, type: string, number: number, doc: string }} FieldDoc
 * @typedef {{ rpc: string, request: string, response: string, doc: string }} RpcDoc
 * @typedef {{ kind: string, type: string }} Symbol
 * @typedef {{ alias: string, canonical: string }} Alias
 * @typedef {object} Schema
 * @property {Record<string, EnumValueDoc[]>} enums enum name -> values (value is the short form, doc from the proto comment)
 * @property {Record<string, FieldDoc[]>} messages message name -> fields (type rendered like the .proto: optional/repeated/map<>)
 * @property {Record<string, RpcDoc[]>} services service name -> RPCs
 * @property {Record<string, string>} docs message, enum or service name -> its own leading comment
 * @property {Record<string, Symbol>} symbols messages, Message.field (+ jsonName), enums, enum values (full+short), services, Service.Method
 * @property {Record<string, string[]>} vocab axis -> the tokens it accepts
 * @property {Record<string, Alias[]>} vocabAliases axis -> the accepted spellings an axis canonicalises at ingest
 */

/**
 * Everything one pass over the files collects.
 * @typedef {object} Collected
 * @property {Schema["enums"]} enums
 * @property {Schema["messages"]} messages
 * @property {Schema["services"]} services
 * @property {Schema["docs"]} docs
 * @property {Schema["symbols"]} symbols
 * @property {Record<string, string>} mapEntries map-entry FQN ("...Message.MetadataEntry") -> rendered "map<K, V>"
 */

// shortName(".fora.v1.Cost") -> "Cost"; (".google.protobuf.Timestamp") -> "Timestamp".
/** @param {string} typeName */
const shortName = (typeName) => typeName.slice(typeName.lastIndexOf(".") + 1);

// Which proto element carries each docs vocabulary axis. The axis ids match what the
// :::proto-vocab directive references.
/** @type {Record<string, { enum: string, value: string } | { message: string, field: string }>} */
const VOCAB_AXES = {
	function: { enum: "RestrictionKind", value: "RESTRICTION_KIND_FUNCTION" },
	geography: { enum: "RestrictionKind", value: "RESTRICTION_KIND_GEOGRAPHY" },
	"user-type": { enum: "RestrictionKind", value: "RESTRICTION_KIND_USER_TYPE" },
	"pricing-unit": { message: "Pricing", field: "unit" },
	"quota-metric": { message: "Quota", field: "metric" },
};

/** @type {Schema | undefined} */
let cached;

export function loadSchema() {
	if (cached) return cached;
	const fds = fromBinary(FileDescriptorSetSchema, readFileSync(fileURLToPath(DESCRIPTOR)));
	/** @type {Collected} */
	const collected = { enums: {}, messages: {}, services: {}, docs: {}, symbols: {}, mapEntries: {} };
	for (const file of fds.file) collectFile(file, collected);
	const { enums, messages, services, docs, symbols } = collected;
	cached = { enums, messages, services, docs, symbols, ...loadVocab(fds) };
	return cached;
}

// baseType is a field's type without its label: a message or enum by short name, a
// scalar by its proto spelling.
/** @param {FieldProto} f */
const baseType = (f) =>
	f.type === TYPE_MESSAGE || f.type === TYPE_ENUM ? shortName(f.typeName) : (SCALAR[f.type] ?? "unknown");

// renderType turns a FieldDescriptorProto into the type string the reference page
// shows: "optional Cost", "repeated string", "map<string, string>", "int32".
/**
 * @param {FieldProto} f
 * @param {Record<string, string>} mapEntries
 */
function renderType(f, mapEntries) {
	if (f.label === LABEL_REPEATED) {
		const entry = mapEntries[f.typeName];
		if (f.type === TYPE_MESSAGE && entry) return entry;
		return `repeated ${baseType(f)}`;
	}
	return f.proto3Optional ? `optional ${baseType(f)}` : baseType(f);
}

// The leading (else trailing) comment of each element, keyed by its SourceCodeInfo path,
// and the leading comment alone: an element's own description, which a trailing comment
// on a declaration line is not.
/** @param {FileProto} file */
function commentsOf(file) {
	/** @type {Map<string, string>} */
	const commentAt = new Map();
	/** @type {Map<string, string>} */
	const leadingAt = new Map();
	for (const loc of file.sourceCodeInfo?.location ?? []) {
		const key = loc.path.join(",");
		const c = (loc.leadingComments || loc.trailingComments || "").trim();
		if (c) commentAt.set(key, c);
		if (loc.leadingComments.trim()) leadingAt.set(key, loc.leadingComments);
	}
	return { commentAt, leadingAt };
}

/**
 * The per-file state the collectors below share.
 * @typedef {object} FileScope
 * @property {Collected} out
 * @property {Map<string, string>} commentAt
 * @property {Map<string, string>} leadingAt
 */

/**
 * @param {FileProto} file
 * @param {Collected} out
 */
function collectFile(file, out) {
	const pkg = file.package ? `.${file.package}` : "";
	/** @type {FileScope} */
	const scope = { out, ...commentsOf(file) };
	file.enumType.forEach((e, ei) => {
		addEnum(scope, e, [F_ENUM, ei]);
	});
	file.messageType.forEach((m, mi) => {
		walkMessage(scope, m, `${pkg}.${m.name}`, [F_MESSAGE, mi]);
	});
	file.service.forEach((s, si) => {
		addService(scope, s, si);
	});
}

/**
 * @param {FileScope} scope
 * @param {EnumProto} e
 * @param {number[]} pathPrefix
 */
function addEnum({ out, commentAt, leadingAt }, e, pathPrefix) {
	out.symbols[e.name] = { kind: "enum", type: e.name };
	out.docs[e.name] = leadingAt.get(pathPrefix.join(",")) ?? "";
	out.enums[e.name] = e.value.map((v, vi) => {
		out.symbols[v.name] = { kind: "enum_value", type: e.name };
		const short = stripEnumPrefix(e.name, v.name);
		if (short !== v.name) out.symbols[short] = { kind: "enum_value", type: e.name };
		return {
			value: short,
			full: v.name,
			number: v.number,
			doc: commentAt.get([...pathPrefix, E_VALUE, vi].join(",")) ?? "",
		};
	});
}

/**
 * @param {FileScope} scope
 * @param {MessageProto} m
 * @param {string} fqn
 * @param {number[]} pathPrefix
 */
function walkMessage(scope, m, fqn, pathPrefix) {
	const { out, commentAt, leadingAt } = scope;
	out.symbols[m.name] = { kind: "message", type: m.name };
	out.docs[m.name] = leadingAt.get(pathPrefix.join(",")) ?? "";
	// Register this message's nested map-entry types BEFORE rendering its fields,
	// so a map field finds its entry's key/value render.
	for (const n of m.nestedType) {
		const [key, value] = n.field;
		if (n.options?.mapEntry && key && value) {
			out.mapEntries[`${fqn}.${n.name}`] = `map<${baseType(key)}, ${baseType(value)}>`;
		}
	}
	out.messages[m.name] = m.field.map((f, fi) => {
		out.symbols[`${m.name}.${f.name}`] = { kind: "field", type: m.name };
		if (f.jsonName && f.jsonName !== f.name) out.symbols[`${m.name}.${f.jsonName}`] = { kind: "field", type: m.name };
		return {
			field: f.name,
			type: renderType(f, out.mapEntries),
			number: f.number,
			doc: commentAt.get([...pathPrefix, M_FIELD, fi].join(",")) ?? "",
		};
	});
	m.enumType.forEach((e, ei) => {
		addEnum(scope, e, [...pathPrefix, M_ENUM, ei]);
	});
	m.nestedType.forEach((n, ni) => {
		if (!n.options?.mapEntry) walkMessage(scope, n, `${fqn}.${n.name}`, [...pathPrefix, M_NESTED, ni]);
	});
}

/**
 * @param {FileScope} scope
 * @param {import("@bufbuild/protobuf/wkt").ServiceDescriptorProto} s
 * @param {number} si
 */
function addService({ out, commentAt, leadingAt }, s, si) {
	out.symbols[s.name] = { kind: "service", type: s.name };
	out.docs[s.name] = leadingAt.get([F_SERVICE, si].join(",")) ?? "";
	out.services[s.name] = s.method.map((m, mi) => {
		out.symbols[`${s.name}.${m.name}`] = { kind: "method", type: s.name };
		return {
			rpc: m.name,
			request: shortName(m.inputType),
			response: shortName(m.outputType),
			doc: commentAt.get([F_SERVICE, si, S_METHOD, mi].join(",")) ?? "",
		};
	});
}

// Vocabulary axes from the custom options, read via the registry (the vocab
// extensions are declared in the descriptor, so getExtension decodes them).
/** @param {import("@bufbuild/protobuf/wkt").FileDescriptorSet} fds */
function loadVocab(fds) {
	const reg = createFileRegistry(fds);
	/** @param {string} name */
	const extension = (name) => {
		const ext = reg.getExtension(name);
		if (!ext) throw new Error(`proto-schema: the descriptor declares no extension ${name}`);
		return ext;
	};
	const exts = {
		enumTokens: extension("fora.v1.vocab_enum"),
		enumAliases: extension("fora.v1.vocab_enum_alias"),
		fieldTokens: extension("fora.v1.vocab"),
	};
	/** @type {Record<string, string[]>} */
	const vocab = {};
	/** @type {Record<string, Alias[]>} */
	const vocabAliases = {};
	for (const [axis, src] of Object.entries(VOCAB_AXES)) {
		const options = axisOptions(reg, src);
		const tokens = "enum" in src ? exts.enumTokens : exts.fieldTokens;
		vocab[axis] = options ? /** @type {string[]} */ (getExtension(options, tokens) ?? []) : [];
		// "alias=canonical" entries, authored beside the tokens (fora/v1/vocab.proto).
		const entries =
			options && "enum" in src ? /** @type {string[]} */ (getExtension(options, exts.enumAliases) ?? []) : [];
		vocabAliases[axis] = entries.map((entry) => {
			const i = entry.indexOf("=");
			return { alias: entry.slice(0, i), canonical: entry.slice(i + 1) };
		});
	}
	return { vocab, vocabAliases };
}

// The options message of the enum value or message field that carries an axis.
/**
 * @param {import("@bufbuild/protobuf").FileRegistry} reg
 * @param {{ enum: string, value: string } | { message: string, field: string }} src
 */
function axisOptions(reg, src) {
	if ("enum" in src) {
		return reg.getEnum(`fora.v1.${src.enum}`)?.values.find((v) => v.name === src.value)?.proto.options;
	}
	return reg.getMessage(`fora.v1.${src.message}`)?.fields.find((f) => f.name === src.field)?.proto.options;
}

// stripEnumPrefix turns PRICING_MODEL_PER_UNIT -> PER_UNIT given enum PricingModel.
// (PascalCase -> SCREAMING_SNAKE prefix; string casing, not source parsing.)
/**
 * @param {string} enumName
 * @param {string} valueName
 */
function stripEnumPrefix(enumName, valueName) {
	const prefix = `${enumName.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toUpperCase()}_`;
	return valueName.startsWith(prefix) ? valueName.slice(prefix.length) : valueName;
}
