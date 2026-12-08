// The evidence behind /resources/transparent-collective/ ("A fair licensing
// collective"). The claims are split by section across collective-evidence-*.ts; this
// module orders the groups as the article's sections run and re-exports the types.
import { adds, ahead, faq } from "./collective-evidence-ahead";
import { journey, selection } from "./collective-evidence-journey";
import { scorecardHow } from "./collective-evidence-scorecard-how";
import { scorecardWho } from "./collective-evidence-scorecard-who";
import { todayLicensing } from "./collective-evidence-today-licensing";
import { todayPools } from "./collective-evidence-today-pools";
import type { EvidenceGroup } from "./collective-evidence-types";
import { world } from "./collective-evidence-world";

export type { EvidenceClaim, EvidenceGroup, EvidenceKind, EvidenceSource } from "./collective-evidence-types";
export { EVIDENCE_CHECKED } from "./collective-evidence-types";

export const EVIDENCE: EvidenceGroup[] = [
	journey,
	{ id: "today", title: "How collectives run today", claims: [...todayPools, ...todayLicensing] },
	world,
	{ id: "scorecard", title: "The scorecard", claims: [...scorecardWho, ...scorecardHow] },
	adds,
	selection,
	ahead,
	faq,
];
