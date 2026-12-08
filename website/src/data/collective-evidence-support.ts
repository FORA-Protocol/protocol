import type { EvidenceClaim, EvidenceKind, EvidenceSource } from "./collective-evidence-types";
import sources from "./collective-sources.json";

export type Src = Omit<EvidenceSource, "locator">;

// The documents the claims cite are data, one record per document, in
// collective-sources.json. `satisfies` has tsc check that every record has a
// string title and by and an optional string url; the loop refuses a field
// that is not one of those, so a misspelt field fails the build instead of
// being dropped.
const SOURCE_FIELDS = new Set(["title", "by", "url"]);
for (const [key, record] of Object.entries(sources)) {
	const unknown = Object.keys(record).filter((field) => !SOURCE_FIELDS.has(field));
	if (unknown.length > 0) {
		throw new Error(`collective-sources.json: ${key} has unknown fields: ${unknown.join(", ")}`);
	}
}
export const S = sources satisfies Record<string, Src>;

export const at = (s: Src, locator?: string): EvidenceSource => ({ ...s, ...(locator ? { locator } : {}) });
/** A FORA spec claim: the readable reference page, the field in the locator. */
export const ref = (anchor: string, field: string): EvidenceSource => ({
	...S.proto,
	url: `/reference/proto-fora/#${anchor}`,
	locator: field,
});

// Recurring quotes.
export const Q = {
	ilcGuideUses: `The AI System uses the publisher’s licensed content under the ILC License, including for training, inference, and grounding, and tracks the usage required for reporting.`,
	ilcUsageFile: `The AI System sends the ILC Platform the licensing payment and a usage reporting file that includes its aggregated use of the publisher’s licensed content.`,
	ilcHeld: `Under the ILC License, these terms and restrictions apply wherever an authorized AI System obtains or uses the content, including content obtained directly from the publisher or through third parties, acquired before the RSL declaration was published, or otherwise held without a license governing its AI use.`,
	ilcNoVote: `Participation under this Agreement does not, by itself, make Publisher a member of ILC or confer any voting, governance, or other membership rights in ILC`,
	ilcNotDisclosed: `Detailed calculations and technical implementation procedures are established in the Allocation Rules and are not publicly disclosed.`,
	ilcFaqExclusive: `Is participation exclusive? No. Participation is non-exclusive. You keep the right to license your content directly to anyone, and any existing licensing deals remain unchanged.`,
	ilcExclude: `Publisher may elect not to participate in any Collective License Agreement with a particular AI Company, or may withdraw some or all of its Designated Content from that AI Company’s Repertoire, at any time and for any reason, by authenticated notice through the Platform.`,
	ilcYahoo: `Yahoo Scout, a new AI answers tool from Yahoo, is confirmed as ILC’s first commercial licensee.`,
	prPool: `“Revenue Share Percent” means the portion of Total Revenue (defined below) allocated for the pool of all content partners in the ProRata Offerings, which shall be fifty percent (50%) of the Total Revenue.`,
	prTotalRevenue: `“Total Revenue” means amounts earned and collected by ProRata from the ProRata Offerings including advertising, subscriptions, and sponsorships (if any)`,
	prFormula: `the product of Per Answer Revenue multiplied by the Revenue Share Percent and the Partner Per Answer Attribution Percent. - “Per Answer Revenue” means the Total Revenue divided by the number of Total Valid Answers in a given period.`,
	prNoTraining: `No. Publisher content supplied to ProRata for attribution is never used for model training.`,
	prRagOnly: `Publishers determine what content they provide, where it appears, and can opt-out at any time; ProRata’s RAG-only design ensures full removability.`,
	cometSplit: `we’re distributing all of that revenue to participating publishers, minus a small portion for Perplexity’s compute costs. Comet Plus is the first compensation model that allocates revenue to our partners based on three types of internet traffic: human visits, search citations, and agent actions.`,
	cccLicense: `CCC’s AI Systems Training License is a voluntary, non-exclusive collective license for organizations training AI systems for uses external to their organization. It provides the rights to lawfully use a wide and diverse repertoire of content for training AI systems, as well as the subsequent use of the trained system as a service`,
	plsUses: `Publishers decide: - whether to participate - which content they make available - the type of generative AI use they wish to license for (training and fine tuning, retrieval-augmented generation).`,
	plsRegulated: `PLS is regulated under the Collective Management of Copyright (EU Directive) Regulations 2016`,
	dpTest: `DPCMO indgik i november 2024 letter of intent med ProRata.AI og i december 2025 en rammeaftale med henblik på at kunne lancere en dansk version af Giat.AI baseret udelukkende på licenseret indhold. Projektet er en test og vil kræve tilslutning fra en kritisk masse af danske presseudgivere.`,
	dpTestNote: `Translation: "In November 2024 DPCMO entered a letter of intent with ProRata.AI, and in December 2025 a framework agreement, with a view to launching a Danish version of Giat.AI [sic, Gist.AI] based solely on licensed content. The project is a test and will require a critical mass of Danish press publishers to join."`,
	dpAssembly: `Den øverste myndighed i DPCMO er generalforsamlingen. Medlemmerne er repræsenteret på generalforsamlingen ved en repræsentation pr. medievirksomhed.`,
	dpAssemblyNote: `Translation: "The highest authority in DPCMO is the general assembly. The members are represented at the general assembly with one representation per media company."`,
	dpApproved: `Kulturministeriet har godkendt DPCMO som forvaltningsorganisation, der kan indgå aftaler med aftalicensvirkning`,
	dpApprovedNote: `Translation: "The Ministry of Culture has approved DPCMO as a management organisation that can enter into agreements with extended-collective-licence effect." DPCMO calls itself "en uafhængig, non-profit forening" (an independent non-profit association) in its transparency report.`,
	dpOpenai: `OpenAI has trained its models on works from Danish press publications at least until the summer of 2024`,
	koPrice: `An annual total remuneration of NOK 45,000,000 (in 2026) shall be paid for the use of protected material under this agreement.`,
	koPaid: `44,1 millioner kroner ble etter avtalen utbetalt til Mediebedriftenes Landsforening (MBL) før sommeren.`,
	koPaidNote: `Translation: "NOK 44.1 million was paid to Mediebedriftenes Landsforening (MBL) under the agreement before the summer." MBL is the Norwegian media businesses' association.`,
	koScope: `This agreement applies to the reproduction and use of text for the National Library’s training of language models from copyright-protected press publications published in Norway up to one year from the date of publication.`,
	koRegulated: `Kopinor er omfattet av lov om kollektiv forvaltning av opphavsrett mv. og står under tilsyn av Patentstyret.`,
	koRegulatedNote: `Translation: "Kopinor is covered by the act on collective management of copyright and is supervised by the Norwegian Industrial Property Office."`,
	koSelection: `The National Library shall determine which publications are used in the training of the various language models.`,
	koPretraining: `This agreement is limited to regulating the National Library’s training of language models on the data governed by this agreement. It does not affect any pre-training that the base models used by the National Library may have undergone.`,
	offerSig: `REQUIRED. Hex-encoded detached Ed25519 signature over the canonical serialization of the ENTIRE Offer — every field, including \`pricing\`, \`terms\` (the full licensing payload), \`expires_at\`, and \`exchange\`.`,
	acceptance: `The agent's detached acceptance signature over this item's \`offer\`.`,
	money: `FORA never touches money. The protocol handles authorization and logging, while actual settlement happens outside the protocol through existing billing infrastructure.`,
	manyTerms: `A resource carries zero or more \`LicenseTerm\` entries, at most 32. Each term is a complete, self-contained access arrangement, and a resource with several terms is the normal case.`,
	brokerSearch: `A Broker runs one catalog search, which its operator chooses per deployment. The search only proposes URIs: prices, license terms and signatures always come from the Exchange, so a search result cannot produce an offer the Exchange does not stand behind.`,
	ndpLicensed: `Members of NDP Nieuwsmedia are providing access to their archives, which include articles from over 30 national and regional news titles.`,
	gptRetain: `TNO will retain 50% of Net Revenues generated with the GPT-NL Model.`,
	gptOptions: `Content Contributors can opt for one of three options: 1) no compensation is claimed, 2) a proportionate share of 50% of the Net Revenues (as defined below) generated with the GPT-NL Model`,
	gptRule: `The quantity of an individual dataset is determined by the number of Tokens that ends up in the Prepared Dataset. … The quality of a dataset depends on the oversampling multiplier used.`,
	gptShare: `The share that a Content Contributor can expect is proportionate to the Data Value of the individual dataset as a relative percentage of the Data Value of the Prepared Dataset.`,
	gptSelect: `Content Contributors each select the training content that they want to contribute to the GPT-NL project.`,
	gptTraining: `license content to TNO for the training and future updating of the GPT-NL Model.`,
	wZurich: `Internationale Online-Plattformen müssen die journalistische Pluralität achten und sich dieser gegenüber neutral verhalten, sie dürfen weder eigene Inhalte noch Inhalte einzelner Medien privilegieren`,
	wZurichNote: `Translation: "International online platforms must respect journalistic plurality and stay neutral towards it; they may favor neither their own content nor that of individual outlets."`,
};

// One scorecard row: a topic, and a constructor per kind of evidence for a scheme's cell.
export const scorecardRow = (row: string, topic: string) => {
	const cell =
		(kind: EvidenceKind) =>
		(
			scheme: string,
			claim: string,
			quote: string | undefined,
			source: EvidenceSource,
			note?: string,
		): EvidenceClaim => ({
			id: `sc-${row}-${scheme}`,
			topic,
			claim,
			...(quote ? { quote } : {}),
			source,
			kind,
			...(note ? { note } : {}),
		});
	return { primary: cell("primary"), reported: cell("reported"), reading: cell("reading") };
};
export const R1 = "Who pays you today?";
export const R2 = "Which uses do you license, and who picks them?";
export const R3 = "Who picks whose content gets used, and is the method published?";
export const R4 = "Who counts the use your share rests on?";
export const R5 = "Is the split rule published?";
export const R6 = "What does the operator keep?";
export const R7 = "Is it regulated, and do members vote?";
export const R8 = "Does it reach copies an AI company took before any license?";
export const pays = scorecardRow("pays", R1);
export const uses = scorecardRow("uses", R2);
export const picks = scorecardRow("picks", R3);
export const counts = scorecardRow("counts", R4);
export const split = scorecardRow("split", R5);
export const keeps = scorecardRow("keeps", R6);
export const governance = scorecardRow("governance", R7);
export const held = scorecardRow("held", R8);
export const NOT_STATED = "Not stated: the scheme's public pages don't say.";

// The basis of every "A pool today" cell: the scorecard rows below.
export const TODAY_BASIS =
	"A summary of the eight schemes, so its basis is the scorecard rows on this page, not one source.";
