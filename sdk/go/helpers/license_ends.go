package helpers

import (
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	forav1 "github.com/FORA-Protocol/protocol/gen/go/fora/v1"
)

// LicenseEndsAt is TransactionResultItem.license_ends_at for an item bought at
// purchasedAt under a term with pricing, whose covering entitlement carries
// period (nil when it carries none, or for a public term). It returns nil when
// the rights never end.
//
// A PRICING_MODEL_FLAT term grants rights for its license_duration_months, or
// forever when it sets none. Rights from any other term end at the period's
// end, or earlier when the term's own duration ends first, and with the term's
// own duration when there is no period.
func LicenseEndsAt(
	pricing *forav1.Pricing,
	period *forav1.EntitlementPeriod,
	purchasedAt time.Time,
) *timestamppb.Timestamp {
	var own *time.Time
	if months := pricing.GetLicenseDurationMonths(); months > 0 {
		end := purchasedAt.AddDate(0, int(months), 0)
		own = &end
	}
	if pricing.GetModel() != forav1.PricingModel_PRICING_MODEL_FLAT && period.GetEnd() != nil {
		end := period.GetEnd().AsTime()
		if own == nil || end.Before(*own) {
			own = &end
		}
	}
	if own == nil {
		return nil
	}
	return timestamppb.New(*own)
}
