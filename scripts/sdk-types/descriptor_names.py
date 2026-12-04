"""Read the names a proto descriptor set gives the messages, fields and enums of the contract.

merge_schema.py and gen_jsonschema.py use them to name what protoc-gen-jsonschema leaves
anonymous: a field's enum or message type, and an inline enum's value set.
"""

from collections.abc import Iterable
from pathlib import Path

from google.protobuf import descriptor_pb2


def load_descriptor(desc_path: str) -> descriptor_pb2.FileDescriptorSet:
    """The compiled FileDescriptorSet, read once and shared by every reader below."""
    fds = descriptor_pb2.FileDescriptorSet()
    fds.ParseFromString(Path(desc_path).read_bytes())
    return fds


# proto field types whose `type_name` names an enum or a message; a scalar has none.
_FIELD_TYPE_ENUM = descriptor_pb2.FieldDescriptorProto.TYPE_ENUM
_FIELD_TYPE_MESSAGE = descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE


def field_type_names_from_descriptor(
    fds: descriptor_pb2.FileDescriptorSet,
) -> dict[str, dict[str, str]]:
    """message simple name -> {proto field name -> the field's enum/message simple name}.

    A scalar field maps to "", which never matches a title. Keyed by SIMPLE name because
    that is what the merged $defs uses; the contract's only nested message is the
    synthetic ErrorDetail.MetadataEntry map entry, which has no schema of its own.
    """
    out: dict[str, dict[str, str]] = {}

    def walk(msgs: Iterable[descriptor_pb2.DescriptorProto]) -> None:
        for m in msgs:
            out[m.name] = {
                f.name: (
                    f.type_name.rsplit(".", 1)[-1]
                    if f.type in (_FIELD_TYPE_ENUM, _FIELD_TYPE_MESSAGE)
                    else ""
                )
                for f in m.field
            }
            walk(m.nested_type)

    for f in fds.file:
        if f.package in ("fora.v1", "fora.admin.v1"):
            walk(f.message_type)
    return out


def enum_names_from_descriptor(fds: descriptor_pb2.FileDescriptorSet) -> dict[frozenset[str], str]:
    """frozenset(value names, sans *_UNSPECIFIED) -> proto enum simple name."""
    out: dict[frozenset[str], str] = {}

    def take(enums: Iterable[descriptor_pb2.EnumDescriptorProto]) -> None:
        for e in enums:
            vals = [v.name for v in e.value if not v.name.endswith("_UNSPECIFIED")]
            if vals:
                out[frozenset(vals)] = e.name

    def walk_msgs(msgs: Iterable[descriptor_pb2.DescriptorProto]) -> None:
        for m in msgs:
            take(m.enum_type)
            walk_msgs(m.nested_type)

    for f in fds.file:
        if f.package not in ("fora.v1", "fora.admin.v1"):
            continue
        take(f.enum_type)
        walk_msgs(f.message_type)
    return out
