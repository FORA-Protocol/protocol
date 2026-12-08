package helpers

import (
	"encoding/json"
	"testing"
	"time"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/internal/vectorio"
	"github.com/gowebpki/jcs"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// wireCanonicalVector pins the wire-to-canonical conversion: wire_json is the
// offer exactly as the Connect codec emits it (snake_case proto names, enums as
// names, EmitUnpopulated zero-inflation; JCS-stabilized so the committed file is
// deterministic), canonical_json is the byte sequence the offer signature covers
// (CanonicalOfferBytes: signature/signature_algorithm cleared, omit-unpopulated,
// JCS). Both sides share the snake_case naming, so what a from-wire canonicalizer
// must actually undo is the zero-inflation and the signature fields — it must map
// wire_json to canonical_json exactly.
type wireCanonicalVector struct {
	Name          string          `json:"name"`
	WireJSON      json.RawMessage `json:"wire_json"`
	CanonicalJSON json.RawMessage `json:"canonical_json"`
	// Outcome is always "accepted": the operation refuses no row of this list.
	Outcome string `json:"outcome"`
}

// wireEmitJSONOptions is the Connect wire emission the broker's codec produces:
// snake_case proto names (UseProtoNames=true, the FORA wire contract) plus
// EmitUnpopulated (see sdk/go/connectserver codec).
var wireEmitJSONOptions = protojson.MarshalOptions{EmitUnpopulated: true, UseProtoNames: true}

// buildWireCanonicalVectors renders a matrix of offers through BOTH pinned
// option sets. The matrix deliberately covers the pruning rules a from-wire
// canonicalizer must implement: an UNSPECIFIED (zero) enum the wire inflates
// but the canonical form omits, a proto3-optional scalar SET to its zero value
// ("" — kept, presence-tracked), Struct ext key order, two Timestamps, and
// repeated message fields.
func buildWireCanonicalVectors(t *testing.T) []wireCanonicalVector {
	t.Helper()
	emit := func(name string, offer *forav1.Offer) wireCanonicalVector {
		wirePJ, err := wireEmitJSONOptions.Marshal(offer)
		if err != nil {
			t.Fatalf("%s: wire proto-JSON marshal: %v", name, err)
		}
		// JCS-stabilize the committed wire form (protojson whitespace/order is not
		// deterministic); JCS sorts and re-encodes but never RENAMES a key, so the
		// codec's snake_case wire shape survives intact.
		wireCanon, err := jcs.Transform(wirePJ)
		if err != nil {
			t.Fatalf("%s: wire JCS: %v", name, err)
		}
		canonical, err := CanonicalOfferBytes(offer)
		if err != nil {
			t.Fatalf("%s: canonical payload: %v", name, err)
		}
		return wireCanonicalVector{Name: name, WireJSON: wireCanon, CanonicalJSON: canonical, Outcome: vectorio.Accepted}
	}

	structExt, err := structpb.NewStruct(map[string]any{
		"zebra": "last", "alpha": "first",
		"nested": map[string]any{"y": 2.0, "x": 1.0},
	})
	if err != nil {
		t.Fatalf("wire-canonical struct ext: %v", err)
	}

	return []wireCanonicalVector{
		// deliveryMethod is the zero enum: the wire renders
		// DELIVERY_METHOD_UNSPECIFIED, the canonical form omits the field.
		emit("unspecified_enum_pruned", &forav1.Offer{
			OfferId:  "offer-wire-unspec",
			Exchange: vectorio.CorpusExchangeHost,
		}),
		// Pricing.unit is proto3 optional: set to "" it is presence-tracked and
		// KEPT by the canonical form, while the sibling non-optional zero scalars
		// the wire inflates are pruned.
		emit("set_empty_optional_unit", &forav1.Offer{
			OfferId:  "offer-wire-unit",
			Exchange: vectorio.CorpusExchangeHost,
			Pricing: &forav1.Pricing{
				Model:    forav1.PricingModel_PRICING_MODEL_FREE,
				Currency: "EUR",
				Unit:     proto.String(""),
			},
		}),
		emit("struct_ext_multi_key", &forav1.Offer{
			OfferId:  "offer-wire-struct",
			Exchange: vectorio.CorpusExchangeHost,
			Ext:      structExt,
		}),
		emit("two_timestamps", &forav1.Offer{
			OfferId:   "offer-wire-two-ts",
			Exchange:  vectorio.CorpusExchangeHost,
			ExpiresAt: timestamppb.New(time.Unix(1_700_000_900, 0).UTC()),
			DataAsOf:  timestamppb.New(time.Unix(1_699_990_000, 0).UTC()),
		}),
		emit("repeated_terms_enum", &forav1.Offer{
			OfferId:        "offer-wire-repeated",
			Exchange:       vectorio.CorpusExchangeHost,
			DeliveryMethod: forav1.DeliveryMethod_DELIVERY_METHOD_DIRECT,
			Pricing: &forav1.Pricing{
				Model: forav1.PricingModel_PRICING_MODEL_PER_UNIT, Rate: "0.05", Currency: "USD",
			},
			Terms: []*forav1.LicenseTerm{
				{Semantics: forav1.TermSemantics_TERM_SEMANTICS_ENUMERATED, Scopes: []string{"ai-train"}},
			},
		}),
	}
}
