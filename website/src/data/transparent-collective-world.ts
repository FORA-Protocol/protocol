import { link as a } from "../lib/resource-markup";
import { SRC } from "./transparent-collective-sources";

const W = {
	stim: "https://www.cisac.org/Newsroom/society-news/stim-launches-worlds-first-collective-ai-music-licence",
	gema: "https://www.gema.de/en/w/generative-ai-licensing-model",
	gemaPlai: "https://www.gema.de/en/w/plai-by-gema-musikdatensatz",
	kopiosto:
		"https://kopiosto.fi/en/kopiosto/for-users-of-works/copying-of-publications-and-works/companies-and-other-organisations/frequently-asked-questions/",
	sitra:
		"https://www.sitra.fi/en/articles/ai-can-create-new-business-opportunities-for-media-a-pilot-project-tests-the-marketplace-concept/",
	cedro: "https://elderecho.com/un-paso-necesario-para-avanzar-en-el-uso-responsable-de-contenidos-por-la-ia",
	dvp: "https://presseagence.fr/paris-droits-voisins-et-ia-la-presse-attaque-de-nouveau-google-devant-lautorite-de-la-concurrence/",
	apig: "https://www.blogdumoderateur.com/google-ai-overviews-presse-francaise-saisit-autorite-concurrence/",
	epc: "https://www.epceurope.eu/post/european-publishers-council-files-formal-antitrust-complaint-against-google-over-ai-overviews-and-ai",
	cjeu: "https://www.dhnet.be/dernieres-depeches/2026/11/03/la-reutilisation-darticles-par-un-chatbot-peut-violer-le-droit-de-lue-6HDNHHLYVFEM3PWKNHFKWQXAUE/",
	kpf: "https://www.journalist.or.kr/news/article.html?no=56814",
	daum: "https://journalist.or.kr/news/article.html?no=61718",
	nsk: "https://www.pressnet.or.jp/statement/copyright/260420_16248.html",
	jpSuits: "https://www.theregister.com/2025/08/26/perplexity_asahi_nikkei_lawsuits/",
	ani: "https://spicyip.com/2026/07/training-chatgpt-on-copyrighted-works-prima-facie-protected-under-indian-copyright-act-delhi-high-court-refuses-interim-injunction-against-openai.html",
	dpiit: "https://intepat.com/blog/ai-training-copyright-india-dpiit-hybrid-model",
	linc: "https://joinlinc.com/ilc/",
	auAgency:
		"https://www.copyright.com.au/membership/ai-and-copyright-new-licensing-opportunities-for-members/collective-licensing-for-ai/",
	auNbi: "https://thenextweb.com/news/australia-news-bargaining-incentive-passes-parliament",
	caOpenai: "https://www.litigate.com/canadian-news-media-companies-v-openai-jurisdiction-motion",
	caAnthropic:
		"https://mobilesyrup.com/2026/10/19/canadian-publishers-launch-copyright-suit-against-ai-company-anthropic/",
	brMeta:
		"https://www.jornaldocomercio.com/economia/2026/11/1269286-justica-proibe-meta-de-usar-conteudo-jornalistico-sem-autorizacao.html",
	brBill:
		"https://www.migalhas.com.br/depeso/422014/ia-e-direitos-autorais-o-que-diz-o-pl-2-338-23-aprovado-pelo-senado",
};
export const WORLD: { region: string; items: { tag: string; who: string; text: string }[] }[] = [
	{
		region: "Europe",
		items: [
			{
				tag: "Live · music",
				who: "Sweden and Germany, music collectives.",
				text: `STIM runs ${a(W.stim, "a collective license")} for AI training and output; its first licensee is Songfox. GEMA licensed ${a(W.gemaPlai, "a training dataset")} to Klangio. It also publishes ${a(W.gema, "a licensing model")} at 30% of an AI provider's net income, with no licensee found.`,
			},
			{
				tag: "Internal use only · test",
				who: "Finland, Kopiosto and a media pilot.",
				text: `Kopiosto's ${a(W.kopiosto, "AI license")} covers a company's own staff, not AI developers. In ${a(W.sitra, "a pilot")}, Finnish news media are "testing content use and pricing models with AI developers".`,
			},
			{
				tag: "Announced",
				who: "Spain, CEDRO.",
				text: `CEDRO signed as ${a(W.cedro, "the exclusive Spanish partner")} of the RSL Collective, a name ILC's partner page still uses. It has no license yet.`,
			},
			{
				tag: "Complaint",
				who: "France, DVP and APIG.",
				text: `${a(W.dvp, "DVP")} and ${a(W.apig, "APIG")} each went to the competition authority in 2026 over Google's AI Overviews and AI Mode.`,
			},
			{
				tag: "Complaint",
				who: "European Union, European Publishers Council.",
				text: `It filed ${a(W.epc, "an antitrust complaint")} over Google's AI Overviews. An Advocate General at the EU's top court ${a(W.cjeu, "says")} chatbot answers can infringe press publishers' rights.`,
			},
		],
	},
	{
		region: "Asia",
		items: [
			{
				tag: "Live",
				who: "Korea, Korea Press Foundation.",
				text: `It ${a(W.kpf, "sells news data")} for AI training from the outlets it manages in trust, 97 of them in 2024. Each outlet sets its own price, and no buyer is named.`,
			},
			{
				tag: "Announced",
				who: "Korea, Daum.",
				text: `The portal ${a(W.daum, "plans a pool")} of KRW 2 billion a year for partner outlets, split each quarter by how often its own AI summaries cite them.`,
			},
			{
				tag: "Litigation",
				who: "Japan, the newspaper association.",
				text: `It ${a(W.nsk, "says")} AI training and AI search need permission. Nikkei and Asahi are ${a(W.jpSuits, "suing Perplexity")}, as is Yomiuri.`,
			},
			{
				tag: "Litigation",
				who: "India, ANI v OpenAI.",
				text: `The Delhi High Court ${a(W.ani, "refused an interim ban")}; ANI has appealed. A government committee has ${a(W.dpiit, "proposed")} a mandatory training license paid into one collective.`,
			},
			{
				tag: "Live",
				who: "Asia, LINC.",
				text: `LINC, a Singapore company, ${a(W.linc, "enrolls Asian publishers in ILC")} and other licensing channels. It names no AI licensee of its own.`,
			},
		],
	},
	{
		region: "Australia",
		items: [
			{
				tag: "Internal use only",
				who: "Copyright Agency.",
				text: `It licenses business staff to use news in AI prompts; ${a(W.auAgency, "a license for AI developers")} is at member consultation. The new ${a(W.auNbi, "News Bargaining Incentive")} leaves AI answer services out.`,
			},
		],
	},
	{
		region: "The Americas",
		items: [
			{
				tag: "Litigation",
				who: "Canada, news publishers.",
				text: `They are suing ${a(W.caOpenai, "OpenAI")}, where the Ontario court kept jurisdiction, and ${a(W.caAnthropic, "Anthropic")}.`,
			},
			{
				tag: "Litigation",
				who: "Brazil, ANJ.",
				text: `ANJ and two other media associations ${a(W.brMeta, "won an injunction")} that bars Meta from using members' content for AI training. A Senate-passed ${a(W.brBill, "AI bill")} would require pay for training.`,
			},
		],
	},
];

export const AHEAD = [
	{
		title: "They run, and some pay.",
		text: `ILC has a licensee in Yahoo Scout. ProRata shares revenue with its partners under a public agreement. Kopinor has paid NOK 44.1 million to MBL. No collective runs on FORA yet.`,
	},
	{
		title: "A legal mandate, and enforcement.",
		text: `CLA, PLS, DPCMO and Kopinor are regulated: the law sets what they must disclose, and a supervisor oversees them. DPCMO is ${a(SRC.dpcmoOpenai, "suing OpenAI")}, and ILC's participation agreement lets it sue unlicensed AI companies in a publisher's name. FORA is a protocol. It has no mandate, and it takes no one to court.`,
	},
	{
		title: "Copies AI companies already hold.",
		text: `ILC's license reaches content that AI companies already hold, "acquired before the RSL declaration was published", says ${a(SRC.ilcGuide, "its guide")}. RSL is the format ILC uses for that declaration. CCC, CLA, Kopinor and NDP license training. A pool on FORA licenses what leaves a fetch record, and a model trained on a copy it already holds leaves none.`,
	},
	{
		title: "A vote.",
		text: `DPCMO's members vote in a general assembly, as its ${a(SRC.dpcmoReport, "transparency report")} sets out. FORA leaves governance to each operator.`,
	},
];
