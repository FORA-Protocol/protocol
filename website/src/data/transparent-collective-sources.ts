// Every external source the page cites.
export const SRC = {
	ilcPress: "https://internetcollective.org/press/ilc-launch-2026",
	ilcFaq: "https://internetcollective.org/faq",
	ilcPublishers: "https://internetcollective.org/publishers",
	ilcGuide: "https://internetcollective.org/docs/publishers/onboard",
	prorataTerms: "https://gist.ai/support/ga/wpnewpartner",
	prorataPublishers: "https://prorata.ai/solutions/publishers-and-creators",
	cometPlus: "https://www.perplexity.ai/hub/blog/introducing-comet-plus",
	cometPartners: "https://www.perplexity.ai/hub/blog/announcing-comet-plus-launch-partners",
	pplxPricing: "https://www.perplexity.ai/hub/pricing",
	pplxDigiday:
		"https://digiday.com/media/how-perplexity-new-revenue-model-works-according-to-its-head-of-publisher-partnerships/",
	cnnSuit:
		"https://www.thewrap.com/industry-news/public-policy-legal/cnn-sues-perplexity-ai-stealing-news-chatbot-copyright/",
	cccSheet: "https://www.copyright.com/wp-content/uploads/2026/03/AISTL-Overview-Sheet.pdf",
	plsNews:
		"https://www.pls.org.uk/news-events-policy/news/pls-offers-new-collective-ai-licensing-opportunity-to-publishers/",
	plsCharter: "https://www.pls.org.uk/distribution-charter/",
	plsFlyer: "https://www.pls.org.uk/media/2425/pls-opt-in-licences_flyer_sept26-digital.pdf",
	dpcmoReport: "https://dpcmo.dk/wp-content/uploads/2026/06/Gennemsigtighedsrapport-2025-1.pdf",
	dpcmoProrata:
		"https://dpcmo.dk/2025/12/10/prorata-partners-with-dpcmo-to-launch-the-first-decentralized-sovereign-ai-answer-engine/",
	dpcmoOpenai: "https://dpcmo.dk/2026/02/27/a-united-danish-media-industry-takes-openai-to-court/",
	kopinorAgreement:
		"https://kopinor.no/wp-content/uploads/2026/02/Agreement-on-the-use-of-copyright-protected-material-in-the-training-of-Norwegian-language-models.pdf",
	ndpNews: "https://ioplus.nl/en/posts/dutch-news-publishers-contribute-to-developing-gpt-nl",
	gptnlRevenue: "https://gpt-nl.nl/publish/pages/7064/annex_6_revenue_sharing_mechanism.pdf",
	gptnlTemplate: "https://gpt-nl.nl/publish/pages/7064/template_content_contributor_agreement_oktober_2025.pdf",
	gptnlProtocol: "https://gpt-nl.nl/publish/pages/7064/annex_2_training_content_protocol.pdf",
	gptnlCharter: "https://gpt-nl.nl/publish/pages/7064/annex_3_governance_charter.pdf",
	zurich:
		"https://www.netzwoche.ch/news/2025-04-11/verlegerverbaende-fordern-regeln-fuer-den-umgang-von-ki-mit-journalistischen",
	kopinorPayout:
		"https://kommunikasjon.ntb.no/pressemelding/19066576/kopinors-storste-utbetaling-noensinne?publisherId=17848361",
};

export const SOURCES = [
	{
		name: "The Internet Licensing Collective",
		items: [
			{
				title: "ILC launches with Yahoo Scout as first commercial partner",
				publisher: "Internet Licensing Collective, press release",
				href: SRC.ilcPress,
			},
			{ title: "For publishers", publisher: "Internet Licensing Collective", href: SRC.ilcPublishers },
			{ title: "Frequently asked questions", publisher: "Internet Licensing Collective", href: SRC.ilcFaq },
			{ title: "Publisher Onboarding Guide", publisher: "Internet Licensing Collective", href: SRC.ilcGuide },
			{
				title: "Publisher Participation Agreement, version 1.0",
				publisher: "Internet Licensing Collective",
				where: "No public URL: the agreement ILC's publisher portal asks publishers to accept",
			},
			{
				title: "ILC Royalty Distribution Policy",
				publisher: "Internet Licensing Collective",
				where: "No public URL: shown to publishers in ILC's publisher portal",
			},
		],
	},
	{
		name: "ProRata and Perplexity",
		items: [
			{ title: "Partner agreement for Gist", publisher: "ProRata.ai", href: SRC.prorataTerms },
			{ title: "For publishers and creators", publisher: "ProRata.ai", href: SRC.prorataPublishers },
			{ title: "Introducing Comet Plus", publisher: "Perplexity", href: SRC.cometPlus },
			{ title: "Announcing Comet Plus launch partners", publisher: "Perplexity", href: SRC.cometPartners },
			{ title: "Pricing", publisher: "Perplexity", href: SRC.pplxPricing },
			{ title: "How Perplexity's new revenue model works", publisher: "Digiday", href: SRC.pplxDigiday },
			{ title: "CNN sues Perplexity", publisher: "TheWrap", href: SRC.cnnSuit },
		],
	},
	{
		name: "CCC, CLA and PLS",
		items: [
			{ title: "AI Systems Training License: overview", publisher: "Copyright Clearance Center", href: SRC.cccSheet },
			{
				title: "PLS offers new collective AI licensing opportunity to publishers",
				publisher: "Publishers' Licensing Services",
				href: SRC.plsNews,
			},
			{ title: "Distribution Charter", publisher: "Publishers' Licensing Services", href: SRC.plsCharter },
			{ title: "PLS opt-in licences: flyer", publisher: "Publishers' Licensing Services", href: SRC.plsFlyer },
		],
	},
	{
		name: "DPCMO and Kopinor",
		items: [
			{ title: "Transparency report 2025 (in Danish)", publisher: "DPCMO", href: SRC.dpcmoReport },
			{ title: "ProRata partners with DPCMO", publisher: "DPCMO", href: SRC.dpcmoProrata },
			{ title: "A united Danish media industry takes OpenAI to court", publisher: "DPCMO", href: SRC.dpcmoOpenai },
			{
				title: "Agreement on the use of copyright-protected material in the training of Norwegian language models",
				publisher: "Kopinor and the National Library of Norway",
				href: SRC.kopinorAgreement,
			},
			{ title: "Kopinor's largest payout ever (in Norwegian)", publisher: "Kopinor, via NTB", href: SRC.kopinorPayout },
		],
	},
	{
		name: "NDP Nieuwsmedia and GPT-NL",
		items: [
			{ title: "Dutch news publishers contribute to developing GPT-NL", publisher: "IO+", href: SRC.ndpNews },
			{ title: "Content Contributor Agreement (template)", publisher: "TNO, GPT-NL", href: SRC.gptnlTemplate },
			{ title: "Annex 2: Training Content Protocol", publisher: "TNO, GPT-NL", href: SRC.gptnlProtocol },
			{ title: "Annex 3: Governance Charter", publisher: "TNO, GPT-NL", href: SRC.gptnlCharter },
			{ title: "Annex 6: Revenue Sharing Mechanism", publisher: "TNO, GPT-NL", href: SRC.gptnlRevenue },
		],
	},
	{
		name: "FORA",
		items: [
			{ title: "Licensing terms", publisher: "FORA documentation", href: "/protocol/licensing-terms/" },
			{ title: "Transaction flow", publisher: "FORA documentation", href: "/protocol/transaction-flow/" },
			{ title: "How money flows", publisher: "FORA documentation", href: "/getting-started/how-money-flows/" },
			{ title: "Protocol reference", publisher: "FORA documentation", href: "/reference/proto-fora/" },
		],
	},
];
