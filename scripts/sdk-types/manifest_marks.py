"""Write what the Go manifests know into the merged JSON Schemas.

The manifests (conformance/requiredgen, uniquegen and byteslengen) hold the authoritative
protovalidate view of three rules that protoschema does not express. merge_schema.py applies
them to the merged document and gen_jsonschema.py to the per-message schemas.
"""

from schema_common import Json


def mark_required(defs: Json, required_fields: Json) -> Json:
    """A field whose proto zero value is rejected by its own rule (enum not_in:[0],
    string min_len/non-empty pattern, numeric gte≥1, explicit required) is required
    on the wire, but protoschema leaves it optional. required_fields (from the Go
    requiredgen manifest — the authoritative protovalidate view) names them per
    message by JSON field name; add each to the message's `required` and drop its
    zero default, so generated Pydantic/Zod reject omission like the Go server."""
    for msg, names in required_fields.items():
        d = defs.get(msg)
        if not isinstance(d, dict) or "properties" not in d:
            continue
        req = set(d.get("required", []))
        for jname in names:
            prop = d["properties"].get(jname)
            if prop is None:
                continue
            req.add(jname)
            if isinstance(prop, dict):
                prop.pop("default", None)
        if req:
            d["required"] = sorted(req)
    return defs


def mark_unique(defs: Json, unique_items: Json) -> Json:
    """A repeated field carrying (buf.validate.field).repeated.unique is a SET on the wire:
    Go protovalidate rejects a duplicate item. protoschema-plugins emits no `uniqueItems`
    keyword at all, so without this the rule reaches neither client while the proto declares
    it. unique_items (from the Go uniquegen manifest — the authoritative protovalidate view)
    names them per message by JSON field name.

    Downstream: json-schema-to-zod compiles `uniqueItems` into a `.refine(...)`, so Zod is
    covered for free. datamodel-code-generator DROPS it for pydantic v2 (its only option,
    --use-unique-items-as-set, would rewrite list[str] as set[str] and lose wire ordering),
    so the Pydantic side is enforced by gen/python/wire/base.py from the generated
    gen/python/wire/unique.py — emitted from this same manifest."""
    for msg, names in unique_items.items():
        d = defs.get(msg)
        if not isinstance(d, dict) or "properties" not in d:
            continue
        for jname in names:
            prop = d["properties"].get(jname)
            if isinstance(prop, dict) and prop.get("type") == "array":
                prop["uniqueItems"] = True
    return defs


def mark_bytes_max_len(defs: Json, bytes_max_len: Json) -> Json:
    """protoschema renders (buf.validate.field).bytes.max_len = n as a maxLength on the
    base64 string that counts the padding characters, which is not exact: 32768 bytes and
    32769 bytes both encode to 43692 characters, so a value one byte over the limit passes
    the schema while Go protovalidate rejects it. bytes_max_len (from the Go byteslengen
    manifest) names the byte limit per field; rewrite the pattern to allow at most
    ceil(4n/3) data characters, which is exact, and keep maxLength as the bound on the
    whole string."""
    for msg, fields in bytes_max_len.items():
        d = defs.get(msg)
        if not isinstance(d, dict) or "properties" not in d:
            continue
        for jname, n in fields.items():
            prop = d["properties"].get(jname)
            if not isinstance(prop, dict):
                continue
            data_chars = -(-4 * n // 3)
            prop["pattern"] = f"^[A-Za-z0-9+/]{{0,{data_chars}}}={{0,2}}$"
    return defs
