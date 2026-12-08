import { z } from "zod";
import {
	GetAccountStatusResponseSchema,
	LicenseSchema,
	LicenseTermSchema,
	ObligationSchema,
	OfferSchema,
	PricingSchema,
	RegistrationFailureSchema,
	ResourceEntrySchema,
	RestrictionSchema,
	WellKnownManifestSchema,
} from "../../../gen/ts/wire/schemas.ts";
import { RULES_BY_MESSAGE } from "./crossfield-rules.ts";
import { asObj } from "./loose-object.ts";
import { RefusalError } from "./refusal.ts";

/** Stable rule-id carried on each cross-field Zod issue via params.ruleId. */
export interface CrossFieldIssueParams {
	ruleId: string;
}

// ---- tolerant field accessors ---------------------------------------------

/**
 * hasCrossFieldRules reports whether `message` (the bare message name, e.g. "Pricing")
 * carries cross-field rules, i.e. whether crossFieldRuleIds accepts it.
 */
export function hasCrossFieldRules(message: string): boolean {
	return Object.hasOwn(RULES_BY_MESSAGE, message);
}

/**
 * crossFieldRuleIds returns the cross-field (message-CEL) rule-ids the instance
 * violates, empty when it passes cross-field validation. Direct analogue of the
 * Go oracle's ValidationRuleIDs(err) over the crossfield corpus.
 */
export function crossFieldRuleIds(message: string, json: unknown): string[] {
	const fn = RULES_BY_MESSAGE[message];
	if (!fn) throw new Error(`crossFieldRuleIds: unknown message ${message}`);
	const o = asObj(json);
	return o ? fn(o) : [];
}

/**
 * checkCrossField returns when the instance breaks no cross-field rule of `message`;
 * otherwise it throws a RefusalError with the token validation_failed that names the
 * rules. crossFieldRuleIds returns the same rules without throwing.
 */
export function checkCrossField(message: string, json: unknown): void {
	const ids = crossFieldRuleIds(message, json);
	if (ids.length > 0) {
		throw new RefusalError("validation_failed", `${message} breaks the cross-field rule(s) ${ids.join(", ")}`);
	}
}

// ---- composed schemas (generated field-level + cross-field refinements) ----
// Exposed so consumers get one schema that enforces BOTH the generated
// field-level rules and the cross-field rules, each cross-field issue carrying
// its stable ruleId in params. The rule-id extraction above is independent of
// field-level validation, so a field error never masquerades as a cross-field
// verdict (and vice versa).

/**
 * The cross-field composition of a generated schema: exactly what `superRefine`
 * returns on it. Spelled as the method's own return type, not as a Zod class,
 * so the published declaration holds under both supported majors — Zod 3 returns
 * a ZodEffects wrapper, Zod 4 returns the schema's own class — while keeping the
 * schema's output and input inference.
 */
export type CrossField<T extends z.ZodTypeAny> = ReturnType<T["superRefine"]>;

function attach<T extends z.ZodTypeAny>(schema: T, message: string): CrossField<T> {
	// Inside the generic, `superRefine` is typed on ZodTypeAny (Output and Input
	// both `any`), which the compiler cannot relate to the deferred ReturnType;
	// each exported constant below is annotated with the concrete CrossField.
	return schema.superRefine((value, ctx) => {
		for (const ruleId of crossFieldRuleIds(message, value)) {
			ctx.addIssue({
				code: z.ZodIssueCode.custom,
				message: `cross-field rule violated: ${ruleId}`,
				params: { ruleId } satisfies CrossFieldIssueParams,
			});
		}
	}) as CrossField<T>;
}

export const GetAccountStatusResponseCrossFieldSchema: CrossField<typeof GetAccountStatusResponseSchema> = attach(
	GetAccountStatusResponseSchema,
	"GetAccountStatusResponse",
);

export const LicenseCrossFieldSchema: CrossField<typeof LicenseSchema> = attach(LicenseSchema, "License");

export const LicenseTermCrossFieldSchema: CrossField<typeof LicenseTermSchema> = attach(
	LicenseTermSchema,
	"LicenseTerm",
);

export const ObligationCrossFieldSchema: CrossField<typeof ObligationSchema> = attach(ObligationSchema, "Obligation");

export const OfferCrossFieldSchema: CrossField<typeof OfferSchema> = attach(OfferSchema, "Offer");

export const PricingCrossFieldSchema: CrossField<typeof PricingSchema> = attach(PricingSchema, "Pricing");

export const RestrictionCrossFieldSchema: CrossField<typeof RestrictionSchema> = attach(
	RestrictionSchema,
	"Restriction",
);

export const RegistrationFailureCrossFieldSchema: CrossField<typeof RegistrationFailureSchema> = attach(
	RegistrationFailureSchema,
	"RegistrationFailure",
);

export const ResourceEntryCrossFieldSchema: CrossField<typeof ResourceEntrySchema> = attach(
	ResourceEntrySchema,
	"ResourceEntry",
);

export const WellKnownManifestCrossFieldSchema: CrossField<typeof WellKnownManifestSchema> = attach(
	WellKnownManifestSchema,
	"WellKnownManifest",
);
