// Command protoc-gen-foravocab is a buf/protoc plugin that reads the FORA
// vocabulary options off every annotated field and enum value and emits, per
// axis and per SDK language (Go, TypeScript, Python), a typed package/module
// with one string constant per registered token, an All/ALL collection, and an
// IsRegistered/isRegistered/is_registered membership check.
//
// Two pairs of options carry the data, one pair per descriptor kind — the
// repeated tokens and the scalar generated-package name:
//   - (fora.v1.vocab) / (fora.v1.vocab_package)           — FieldOptions
//     extensions 50001/50003, on fields whose axis is the field itself
//     (Pricing.unit, Quota.metric).
//   - (fora.v1.vocab_enum) / (fora.v1.vocab_enum_package) — EnumValueOptions
//     extensions 50002/50004, on enum values that SELECT an axis (RestrictionKind
//     values select the function / geography / user-type token lists carried in
//     Restriction.permitted/prohibited).
//
// Everything — the tokens AND the target package name — is authored in exactly
// one place, the options on the field or enum value, so the generated constants,
// the membership check, and the package layout all derive from the proto and
// cannot drift. There is no hand-maintained axis→package table in this plugin.
// The plugin reads the options STRUCTURALLY (it does not parse CEL).
//
// The options are read through cmd/internal/protoopts, which resolves fora.v1's
// extensions from the request itself; its package doc says why.
package main

import (
	"fmt"

	"google.golang.org/protobuf/compiler/protogen"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/pluginpb"

	"github.com/FORA-Protocol/protocol/cmd/internal/protoopts"
)

const (
	// Token extensions — the repeated registered tokens for an axis.
	vocabFieldExtNumber = 50001 // (fora.v1.vocab) on FieldOptions
	vocabEnumExtNumber  = 50002 // (fora.v1.vocab_enum) on EnumValueOptions
	// Package extensions — the generated package/module name for the axis. These
	// replace the former hand-maintained axis→package maps: the mapping now lives
	// in the proto, next to the tokens, so adding an axis touches only the .proto
	// and never this plugin.
	vocabFieldPkgExtNumber = 50003 // (fora.v1.vocab_package) on FieldOptions
	vocabEnumPkgExtNumber  = 50004 // (fora.v1.vocab_enum_package) on EnumValueOptions
	// Alias extension — accepted spellings that canonicalise to a registered
	// token, authored beside the tokens as "alias=canonical" entries. Enum-value
	// axes only today; a field-axis twin takes the next slot when an axis needs
	// one.
	vocabEnumAliasExtNumber = 50005 // (fora.v1.vocab_enum_alias) on EnumValueOptions

	vocabFieldExtName     = "fora.v1.vocab"
	vocabEnumExtName      = "fora.v1.vocab_enum"
	vocabFieldPkgExtName  = "fora.v1.vocab_package"
	vocabEnumPkgExtName   = "fora.v1.vocab_enum_package"
	vocabEnumAliasExtName = "fora.v1.vocab_enum_alias"
)

func main() {
	protogen.Options{}.Run(generate)
}

// generate emits the vocab packages of every file the request asks to generate.
func generate(gen *protogen.Plugin) error {
	gen.SupportedFeatures = uint64(pluginpb.CodeGeneratorResponse_FEATURE_PROTO3_OPTIONAL)

	exts, err := findVocabExts(gen)
	if err != nil {
		return err
	}
	if exts.field == nil && exts.enum == nil {
		// This request carries neither vocab extension descriptor (e.g. a
		// sibling module split with no vocab-bearing descriptor). Nothing
		// to generate.
		return nil
	}
	for _, f := range gen.Files {
		if !f.Generate {
			continue
		}
		if err := exts.genFile(gen, f); err != nil {
			return err
		}
	}
	return nil
}

// vocabExts are the vocab extension descriptors the request carries. A nil member
// is an extension the request does not declare.
type vocabExts struct {
	field, fieldPkg          protoreflect.ExtensionTypeDescriptor
	enum, enumPkg, enumAlias protoreflect.ExtensionTypeDescriptor
}

func findVocabExts(gen *protogen.Plugin) (vocabExts, error) {
	resolver, err := protoopts.BuildResolver(gen.Request.GetProtoFile())
	if err != nil {
		return vocabExts{}, fmt.Errorf("build extension resolver: %w", err)
	}
	return vocabExts{
		field:     protoopts.FindExtension(resolver, vocabFieldExtName, vocabFieldExtNumber),
		fieldPkg:  protoopts.FindExtension(resolver, vocabFieldPkgExtName, vocabFieldPkgExtNumber),
		enum:      protoopts.FindExtension(resolver, vocabEnumExtName, vocabEnumExtNumber),
		enumPkg:   protoopts.FindExtension(resolver, vocabEnumPkgExtName, vocabEnumPkgExtNumber),
		enumAlias: protoopts.FindExtension(resolver, vocabEnumAliasExtName, vocabEnumAliasExtNumber),
	}, nil
}

// genFile emits the field axes of f's messages, then the enum axes of its
// top-level enums and of the enums nested in its messages.
func (x vocabExts) genFile(gen *protogen.Plugin, f *protogen.File) error {
	if x.field != nil {
		for _, msg := range f.Messages {
			if err := x.genMessage(gen, msg); err != nil {
				return err
			}
		}
	}
	if x.enum == nil {
		return nil
	}
	for _, enum := range f.Enums {
		if err := x.genEnum(gen, enum); err != nil {
			return err
		}
	}
	for _, msg := range f.Messages {
		if err := x.genNestedEnums(gen, msg); err != nil {
			return err
		}
	}
	return nil
}

func (x vocabExts) genMessage(gen *protogen.Plugin, msg *protogen.Message) error {
	for _, nested := range msg.Messages {
		if err := x.genMessage(gen, nested); err != nil {
			return err
		}
	}
	for _, field := range msg.Fields {
		if err := x.genField(gen, field); err != nil {
			return err
		}
	}
	return nil
}

func (x vocabExts) genField(gen *protogen.Plugin, field *protogen.Field) error {
	tokens, err := protoopts.ReadStringList(x.field, field.Desc.Options())
	if err != nil {
		return fmt.Errorf("read (fora.v1.vocab) on %s: %w", field.Desc.FullName(), err)
	}
	if len(tokens) == 0 {
		return nil
	}
	pkg, err := protoopts.ReadString(x.fieldPkg, field.Desc.Options())
	if err != nil {
		return fmt.Errorf("read (fora.v1.vocab_package) on %s: %w", field.Desc.FullName(), err)
	}
	if pkg == "" {
		return fmt.Errorf(
			"field %s carries (fora.v1.vocab) but no (fora.v1.vocab_package); add the package name on the field",
			field.Desc.FullName(),
		)
	}
	// A field axis carries no alias option today; it still emits the alias
	// face (empty) so every axis package has the same shape.
	return emit(gen, pkg, string(field.Desc.FullName()), tokens, nil)
}

func (x vocabExts) genNestedEnums(gen *protogen.Plugin, msg *protogen.Message) error {
	for _, enum := range msg.Enums {
		if err := x.genEnum(gen, enum); err != nil {
			return err
		}
	}
	for _, nested := range msg.Messages {
		if err := x.genNestedEnums(gen, nested); err != nil {
			return err
		}
	}
	return nil
}

func (x vocabExts) genEnum(gen *protogen.Plugin, enum *protogen.Enum) error {
	for _, val := range enum.Values {
		if err := x.genEnumValue(gen, val); err != nil {
			return err
		}
	}
	return nil
}

func (x vocabExts) genEnumValue(gen *protogen.Plugin, val *protogen.EnumValue) error {
	tokens, err := protoopts.ReadStringList(x.enum, val.Desc.Options())
	if err != nil {
		return fmt.Errorf("read (fora.v1.vocab_enum) on %s: %w", val.Desc.FullName(), err)
	}
	if len(tokens) == 0 {
		return nil
	}
	pkg, err := protoopts.ReadString(x.enumPkg, val.Desc.Options())
	if err != nil {
		return fmt.Errorf("read (fora.v1.vocab_enum_package) on %s: %w", val.Desc.FullName(), err)
	}
	if pkg == "" {
		return fmt.Errorf(
			"enum value %s carries (fora.v1.vocab_enum) but no (fora.v1.vocab_enum_package); "+
				"add the package name on the value",
			val.Desc.FullName(),
		)
	}
	rawAliases, err := protoopts.ReadStringList(x.enumAlias, val.Desc.Options())
	if err != nil {
		return fmt.Errorf("read (fora.v1.vocab_enum_alias) on %s: %w", val.Desc.FullName(), err)
	}
	aliases, err := parseAliases(tokens, rawAliases)
	if err != nil {
		return fmt.Errorf("(fora.v1.vocab_enum_alias) on %s: %w", val.Desc.FullName(), err)
	}
	return emit(gen, pkg, string(val.Desc.FullName()), tokens, aliases)
}
