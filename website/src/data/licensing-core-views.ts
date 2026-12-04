// The Licensing Core explorer on /protocol/: the same licenses, seen through
// RSL 1.0 and IAB CoMP 1.0. For each license in
// licensing-core-licenses.ts's LICENSES, `rows[i]` says how the other standard expresses that license's
// clause `rows[i]`, and `file` is the declaration that says as much of the
// license as the standard can.
//
// Sources, pinned:
// - RSL 1.0: RSL-SPEC-1.0, "Status Recommendation ... Published 2025-12-10",
//   https://rslstandard.org/rsl, checked 2026-11-13.
// - CoMP 1.0: IABTechLab/CoMP CoMP-1.0.md at commit 880238e0 (blob aa8c796b),
//   the revision proto/comp/v1/comp.proto mirrors, checked 2026-11-13.
//
// Statuses compare each standard with the FORA term, clause by clause. The
// rule (decided 2026-11-13): a clause with no field is "linked" when the
// declaration links a document that carries it (RSL <standard> or <terms>,
// CoMP licenseurl), and "none" when nothing is linked or the gap is in the
// link itself (no digest). A field that points to the license for its value
// (CoMP max 1) is "differs".

import { VIEWS_CATALOG } from "./licensing-core-views-catalog";
import { VIEWS_COMMERCE } from "./licensing-core-views-commerce";
import { VIEWS_COPYLEFT } from "./licensing-core-views-copyleft";
import { VIEWS_OPEN } from "./licensing-core-views-open";
import type { Standard, View } from "./licensing-core-views-types";

export type { Standard, Status, View } from "./licensing-core-views-types";
export { STATUSES } from "./licensing-core-views-types";

export const STANDARDS: Standard[] = [
	{
		id: "rsl",
		name: "RSL 1.0",
		fileLabel: "license.xml",
		intro:
			"Really Simple Licensing: an XML file the publisher hosts, telling crawlers and other automated clients what they may do with the content and what they owe for it.",
		source: {
			label: "RSL 1.0 specification",
			href: "https://rslstandard.org/rsl",
			pin: "published 2025-12-10, errata through 2026-08-07",
		},
	},
	{
		id: "comp",
		name: "IAB CoMP 1.0",
		fileLabel: "CoMP Package",
		intro:
			"IAB Tech Lab's Content Monetization Protocols: the content owner answers an AI system's request with a package that describes the content, its price and where the license is. CoMP leaves the license terms to be negotiated beforehand.",
		source: {
			label: "CoMP 1.0 specification",
			href: "https://github.com/IABTechLab/CoMP/blob/880238e0100b3d0d67d5afd7357a18fc21a97be5/CoMP-1.0.md",
			pin: "commit 880238e0",
		},
	},
];

export const VIEWS: Record<string, Record<Standard["id"], View>> = {
	...VIEWS_OPEN,
	...VIEWS_COPYLEFT,
	...VIEWS_COMMERCE,
	...VIEWS_CATALOG,
};
