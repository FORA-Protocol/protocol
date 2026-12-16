package helpers_test

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
	"github.com/FORA-Protocol/protocol/sdk/go/helpers"
)

// TestLicenseEndsAt pins the end of the rights a purchase grants: a flat term
// keeps its own duration or never ends, whatever the period; any other term
// ends at the period's end or its own duration, whichever comes first; without
// a period, the term's own duration decides.
func TestLicenseEndsAt(t *testing.T) {
	bought := time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC)
	periodEnd := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	period := &forav1.EntitlementPeriod{Start: timestamppb.New(bought.AddDate(0, 0, -14)), End: timestamppb.New(periodEnd)}
	flat := func(months *int32) *forav1.Pricing {
		return &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_FLAT, LicenseDurationMonths: months}
	}
	perUnit := func(months *int32) *forav1.Pricing {
		return &forav1.Pricing{Model: forav1.PricingModel_PRICING_MODEL_PER_UNIT, LicenseDurationMonths: months}
	}
	inMonths := func(n int) *time.Time { t := bought.AddDate(0, n, 0); return &t }
	for _, c := range []struct {
		name    string
		pricing *forav1.Pricing
		period  *forav1.EntitlementPeriod
		want    *time.Time
	}{
		{"flat with a duration survives the period", flat(proto.Int32(12)), period, inMonths(12)},
		{"flat without a duration never ends", flat(nil), period, nil},
		{"per-unit ends at the period's end", perUnit(proto.Int32(12)), period, &periodEnd},
		{"a zero duration counts as none", perUnit(proto.Int32(0)), period, &periodEnd},
		{
			"a period end later than the own duration", perUnit(proto.Int32(1)),
			&forav1.EntitlementPeriod{End: timestamppb.New(bought.AddDate(0, 3, 0))}, inMonths(1),
		},
		{"no period: the term's own duration", perUnit(proto.Int32(6)), nil, inMonths(6)},
		{"no period and no duration never ends", perUnit(nil), nil, nil},
	} {
		got := helpers.LicenseEndsAt(c.pricing, c.period, bought)
		if (got == nil) != (c.want == nil) || (got != nil && !got.AsTime().Equal(*c.want)) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
