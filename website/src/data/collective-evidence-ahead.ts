import { at, Q, ref, S } from "./collective-evidence-support";
import type { EvidenceGroup } from "./collective-evidence-types";

export const ahead: EvidenceGroup = {
	id: "ahead",
	title: "Where others are ahead of FORA",
	claims: [
		{
			id: "ahead-ilc-licensee",
			topic: "They run, and some pay",
			claim: "ILC has a licensee in Yahoo Scout.",
			quote: Q.ilcYahoo,
			source: at(S.ilcPress),
			kind: "primary",
		},
		{
			id: "ahead-prorata-shares",
			topic: "They run, and some pay",
			claim: "ProRata shares revenue with its partners under a public agreement.",
			quote: Q.prPool,
			source: at(S.prMsa, "definitions"),
			kind: "primary",
		},
		{
			id: "ahead-kopinor-paid",
			topic: "They run, and some pay",
			claim: "Kopinor has paid NOK 44.1 million to MBL.",
			quote: Q.koPaid,
			source: at(S.koPayout),
			kind: "primary",
			note: Q.koPaidNote,
		},
		{
			id: "ahead-none-on-fora",
			topic: "They run, and some pay",
			claim: "No collective runs on FORA yet.",
			source: at(S.fora),
			kind: "reading",
			note: "The FORA project's own status.",
		},
		{
			id: "ahead-regulated",
			topic: "A legal mandate, and enforcement",
			claim:
				"CLA, PLS, DPCMO and Kopinor are regulated: the law sets what they must disclose, and a supervisor oversees them.",
			quote: Q.plsRegulated,
			source: at(S.plsReport, '"Compliance and code of conduct"'),
			kind: "primary",
			note: 'DPCMO: #dpcmo-regulated. Kopinor: "Kopinor er omfattet av lov om kollektiv forvaltning av opphavsrett mv. og står under tilsyn av Patentstyret." (Kopinor is covered by the act on collective management of copyright and is supervised by the Norwegian Industrial Property Office; Kopinor annual report.)',
		},
		{
			id: "ahead-dpcmo-suing",
			topic: "A legal mandate, and enforcement",
			claim: "DPCMO is suing OpenAI.",
			quote: Q.dpOpenai,
			source: at(S.dpOpenai),
			kind: "primary",
		},
		{
			id: "ahead-ilc-attorney",
			topic: "A legal mandate, and enforcement",
			claim: "ILC's participation agreement lets it sue unlicensed AI companies in a publisher's name.",
			quote: `to bring such proceedings in the name of Publisher, in the name of ILC, or in the name of such other person, as applicable law permits`,
			source: at(S.ppa, "§5.4(c)"),
			kind: "primary",
			note: 'The same clause appoints ILC "as Publisher’s true and lawful attorney-in-fact".',
		},
		{
			id: "ahead-fora-no-mandate",
			topic: "A legal mandate, and enforcement",
			claim: "FORA is a protocol: it has no mandate, and it takes no one to court.",
			source: at(S.fora),
			kind: "reading",
			note: "FORA defines a wire format; enforcement is left to the parties.",
		},
		{
			id: "ahead-ilc-held",
			topic: "Copies AI companies already hold",
			claim:
				'ILC\'s license reaches content that AI companies already hold, "acquired before the RSL declaration was published".',
			quote: Q.ilcHeld,
			source: at(S.ilcGuide, '"What an RSL declaration does"'),
			kind: "primary",
		},
		{
			id: "ahead-rsl",
			topic: "Copies AI companies already hold",
			claim: "RSL is the format ILC uses for that declaration.",
			quote: `The ILC licensing platform uses the open RSL (Really Simple Licensing) standard to enable publishers specify which content is available for AI licensing.`,
			source: at(S.ilcFaq, '"How is the ILC related to RSL?"'),
			kind: "primary",
		},
		{
			id: "ahead-training-licensed",
			topic: "Copies AI companies already hold",
			claim: "CCC, CLA, Kopinor and NDP license training.",
			quote: Q.cccLicense,
			source: at(S.cccSheet),
			kind: "primary",
			note: 'CLA: "training and fine tuning" (#cla-uses). Kopinor: #kopinor-scope. NDP: #sc-uses-ndp.',
		},
		{
			id: "ahead-fora-no-held",
			topic: "Copies AI companies already hold",
			claim:
				"A pool on FORA licenses what leaves a fetch record, and a model trained on a copy it already holds leaves none.",
			quote: Q.offerSig,
			source: ref("offer", "Offer.signature"),
			kind: "reading",
			note: "See #sc-held-fora.",
		},
		{
			id: "ahead-dpcmo-assembly",
			topic: "A vote",
			claim: "DPCMO's members vote in a general assembly.",
			quote: Q.dpAssembly,
			source: at(S.dpReport, "page 4"),
			kind: "primary",
			note: Q.dpAssemblyNote,
		},
		{
			id: "ahead-fora-governance",
			topic: "A vote",
			claim: "FORA leaves governance to each operator.",
			source: at(S.fora),
			kind: "reading",
			note: "The protocol defines no governance for a pool.",
		},
		{
			id: "ahead-fora-pool-term",
			topic: "Excluding one AI company",
			claim:
				"On FORA, the operator admits AI companies to the pool, and a publisher's pool term covers each one it admits.",
			quote: `Scope-gating: the Exchange presents an offer for this term only when the scopes in the requester's signed request (Requester.scopes) cover ALL of these scopes (AND-semantics). Empty = public. A subscription term is Pricing{model:FREE} + scopes:["subscription:..."].`,
			source: ref("licenseterm", "LicenseTerm.scopes"),
			kind: "primary",
			note: "The operator grants the pool's scope to the AI companies it admits; the publisher's pool term is presented to any agent holding it.",
		},
	],
};

export const adds: EvidenceGroup = {
	id: "adds",
	title: "What FORA adds",
	claims: [
		{
			id: "adds-lead",
			claim: "No scheme's public documents offer the points below.",
			source: at(S.scorecard),
			kind: "reading",
			note: 'Based on the scorecard rows "Who counts", "Is the split rule published?" and the statements under #adds-statements, across the eight schemes.',
		},
		{
			id: "adds-record-schemes",
			claim:
				"In the six schemes that say how use is counted, the AI company reports its own use, the operator or the licensee counts it, or no one counts per use; CCC and CLA haven't said for AI.",
			quote: Q.ilcUsageFile,
			source: at(S.ilcGuide, '"How ILC licensing works"'),
			kind: "reading",
			note: 'Basis: the scorecard row "Who counts the use your share rests on?" (#sc-counts-ilc to #sc-counts-ndp). ILC: the AI company. ProRata and DPCMO: ProRata\'s engine. Perplexity: its own traffic. NDP: TNO, the licensee. Kopinor: a lump sum.',
		},
		{
			id: "adds-record-fora",
			claim:
				"On FORA, every fetch is a transaction for one URL; the operator's Exchange signs the offer, and the AI company signs its acceptance.",
			quote: Q.acceptance,
			source: ref("transactionitem", "TransactionItem.agent_acceptance"),
			kind: "primary",
			note: "The Exchange's signature covers the entire offer (Offer.signature, #journey-counted-fora).",
		},
		{
			id: "adds-audit-only",
			claim: "The schemes' public terms offer at most an audit or a dispute right.",
			quote: `Partner may request to have an independent third party confidentially inspect the Records if it reasonably disputes Revenue Share paid under this Agreement.`,
			source: at(S.prMsa, "§6"),
			kind: "reading",
			note: 'ProRata allows an inspection in a dispute; ILC says it "supports auditing of license compliance" (publishers page); CLA\'s general method includes "usage audits". No scheme describes checking each report against a record it didn\'t get from the payer.',
		},
		{
			id: "adds-reconcile",
			claim:
				"On FORA, the operator reconciles each AI company's report with the fetch records before it splits the pool.",
			quote: `The agent reports what it consumed, not what it estimated: an Exchange MUST NOT refuse a report because this differs from the estimate, in either direction.`,
			source: ref("usagereport", "UsageReport.consumed_quantity"),
			kind: "reading",
			note: "The protocol binds each report to its transaction; the reconciliation is the operator's job in the article's design.",
		},
		{
			id: "adds-recompute-seven",
			claim: "Seven of the eight don't publish enough to redo the sum.",
			quote: Q.ilcNotDisclosed,
			source: at(S.policy, "§1"),
			kind: "reading",
			note: 'Basis: the scorecard row "Is the split rule published?" (#sc-split-ilc to #sc-split-ndp).',
		},
		{
			id: "adds-recompute-gptnl",
			claim:
				"GPT-NL publishes its rule; its public documents don't say whether a contributor gets the token counts and quality scores the sum needs.",
			quote: Q.gptShare,
			source: at(S.gptRevenue, "§2.1"),
			kind: "reading",
			note: "The rule is published (#sc-split-ndp). Absence: no contributor statement or report of token counts and scores was found; the agreement itself is confidential (template §11).",
		},
		{
			id: "adds-recompute-fora",
			claim:
				"On FORA, your statement gives your weight, the total weight, the pool, the operator's cut and the version of the rule.",
			source: at(S.fora),
			kind: "reading",
			note: "The article's design for the operator's statement.",
		},
		{
			id: "adds-statements",
			claim:
				"ProRata sends monthly statements down to the article; ILC sends periodic ones and makes them confidential; none promises data per fetch.",
			quote: `ProRata will deliver to Partner (including by making available to partner a web-based access to the information) a statement of Partner Revenue Share for the preceding month`,
			source: at(S.prMsa, '§6, "Reporting"'),
			kind: "primary",
			note: 'ProRata\'s statement goes to "Partner-level", publication and article detail. ILC: "ILC shall provide Publisher with periodic royalty statements through the Platform" (§4.1), and statements are "confidential information of ILC" (§7.5). "None promises data per fetch" is an absence across the eight.',
		},
		{
			id: "adds-own-data",
			claim: "On FORA, you see each of your transactions, and the report filed against it, as it arrives.",
			quote: Q.offerSig,
			source: ref("offer", "Offer.signature"),
			kind: "reading",
			note: "The protocol creates a record per transaction; showing it to the publisher as it arrives is the operator's dashboard in the article's design.",
		},
		{
			id: "adds-own-terms",
			claim:
				"Your own priced terms beside the pool's: join the pool with one term for everything, or a term per section and per use; terms you price yourself run next to it, and the same fetch records back both.",
			quote: Q.manyTerms,
			source: at(S.terms, '"Overview"'),
			kind: "primary",
		},
		{
			id: "adds-limit",
			claim:
				"A record proves the fetch; what a model did with the page afterward comes from the AI company's report, and an audit checks it.",
			quote: Q.offerSig,
			source: ref("offer", "Offer.signature"),
			kind: "reading",
			note: "The signatures cover what was offered and accepted for one fetch. Use inside the model leaves no record outside the AI company.",
		},
	],
};

export const faq: EvidenceGroup = {
	id: "faq",
	title: "Questions publishers ask",
	claims: [
		{
			id: "faq-cost",
			claim: "FORA is free; each collective chooses how it prices its service.",
			quote: `FORA is free. Each collective chooses how it prices its service.`,
			source: at(S.fora),
			kind: "primary",
			note: "The FORA project's statement.",
		},
		{
			id: "faq-keep-one-out",
			claim:
				"A publisher keeps one AI company out by scoping its terms to the AI companies it licenses; any it leaves out get no offer.",
			quote: `For a term the Exchange gates behind a delegation, it presents the term only when a verified delegation grants those scopes`,
			source: at(S.terms, "Licensing terms, opening section"),
			kind: "primary",
			note: "A term is presented only to requesters whose verified delegation grants its scopes, so an AI company outside those scopes gets no offer for it.",
		},
		{
			id: "faq-money",
			claim:
				"The operator collects the fees and pays publishers through its own payment provider; the protocol signs and records, and never moves money.",
			quote: Q.money,
			source: at(S.money, '"The Billing Chain"'),
			kind: "primary",
		},
		{
			id: "faq-ilc-allows",
			claim: "ILC allows a publisher to join a collective on FORA as well.",
			quote: Q.ilcFaqExclusive,
			source: at(S.ilcFaq, '"Is participation exclusive?"'),
			kind: "primary",
		},
		{
			id: "faq-exclude-first",
			claim: "If you want an ILC licensee to pay through a FORA collective, exclude it in ILC first.",
			quote: Q.ilcExclude,
			source: at(S.ppa, "§2.4"),
			kind: "reading",
			note: "The portal check requires a declaration that grants every AI use (#ilc-uses-portal), so the same AI company would otherwise hold a license for the same uses twice. Exclusion in ILC is per AI company.",
		},
		{
			id: "faq-no-training",
			claim:
				"A collective on FORA doesn't license training: the pool licenses uses that start with a fetch, and a model that trains on a copy it holds fetches nothing.",
			quote: Q.offerSig,
			source: ref("offer", "Offer.signature"),
			kind: "reading",
			note: "The article's design for a pool; see #sc-held-fora.",
		},
		{
			id: "faq-own-training",
			claim: "You can still license training on your own priced term.",
			quote: Q.manyTerms,
			source: at(S.terms, '"Overview"'),
			kind: "primary",
			note: 'A term\'s use restriction can permit training ("What the agent may do with the resource", "Restrictions"); a priced term sits beside the pool term on the same resource.',
		},
		{
			id: "faq-why-join",
			claim: "An AI company outside the collective meets a per-fetch price or a block at each member's pages.",
			quote: `A publisher's edge that refuses a request for licensed content carrying no valid signed URL answers \`403\` and SHOULD send \`X-Content-Rules\`, the absolute URL of the publisher's manifest`,
			source: at(S.proto, '"Edge discovery headers"'),
			kind: "primary",
			note: "The manifest lists the Exchanges that sell the content. One license to many publishers and one report format are the collective's design, as the article describes it.",
		},
		{
			id: "faq-no-law",
			claim: "No law makes an AI company join a collective.",
			quote: Q.cccLicense,
			source: at(S.cccSheet),
			kind: "reading",
			note: 'The collective AI licenses in this field are voluntary: CCC\'s is "voluntary", and PLS says "The scheme is entirely voluntary and opt-in". India\'s committee has only proposed a mandatory license (#w-dpiit). Unlike the US compulsory license for music (see /resources/music-dsp/), no statute found compels an AI company to take one.',
		},
	],
};
