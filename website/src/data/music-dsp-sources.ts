const CHECKED = "2026-11-13";

export const SRC = {
	loud: "https://loudandclear.byspotify.com/faq/",
	spEligibility: "https://support.spotify.com/us/artists/article/track-monetization-eligibility/",
	sp20f: "https://www.sec.gov/Archives/edgar/data/1639920/000162828026006874/ck0001639920-20251231.htm",
	discovery: "https://artists.spotify.com/discovery-mode",
	dmHelp: "https://support.spotify.com/us/artists/article/using-discovery-mode-in-spotify-for-artists/",
	cfr: "https://www.ecfr.gov/current/title-37/section-385.21",
	usc: "https://www.law.cornell.edu/uscode/text/17/115",
	mlcAudits: "https://www.themlc.com/dsp-audits",
	mlcMeeting:
		"https://www.themlc.com/news/the-mlc-holds-annual-membership-meeting-highlights-more-than-4.2-billion-in-total-royalties-distributed-and-announces-date-of-first-monthly-market-share-distribution",
	apple: "https://9to5mac.com/2021/04/16/apples-full-letter-to-artists-on-apple-music-streaming-payouts/",
	spatial:
		"https://techcrunch.com/2024/01/22/apple-will-pay-artists-more-to-have-a-spatial-audio-version-on-apple-music/",
	scHelp: "https://help.soundcloud.com/hc/en-us/articles/1260801306810-Fan-powered-Royalties",
	scGuide: "https://soundcloud.com/topic/category/how-artists-get-paid-from-streaming/",
	deezerUmg:
		"https://newsroom-deezer.com/2023/09/universal-music-group-and-deezer-to-launch-the-first-comprehensive-artist-centric-music-streaming-model/",
	deezerSacem2023:
		"https://newsroom-deezer.com/2023/10/deezer-and-sacem-to-explore-artist-centric-streaming-model-for-publishing-rights/",
	deezerAcps:
		"https://newsroom-deezer.com/2025/01/deezer-and-sacem-partner-for-fairer-remuneration-of-publishing-rights-with-the-artist-centric-streaming-model/",
	cma: "https://assets.publishing.service.gov.uk/media/6384f43ee90e077898ccb48e/Music_and_streaming_final_report.pdf",
	crmDirective: "https://eur-lex.europa.eu/eli/dir/2014/26/oj",
	proto: "/reference/proto-fora/",
};

export const SOURCES = [
	{
		name: "Streaming services",
		items: [
			{ title: "Loud & Clear: FAQ", publisher: "Spotify", href: SRC.loud, checked: CHECKED },
			{
				title: "Track monetization eligibility",
				publisher: "Spotify for Artists",
				href: SRC.spEligibility,
				checked: CHECKED,
			},
			{
				title: "Annual report on Form 20-F",
				publisher: "Spotify Technology S.A., filed with the US SEC",
				href: SRC.sp20f,
				checked: CHECKED,
			},
			{ title: "Discovery Mode", publisher: "Spotify for Artists", href: SRC.discovery, checked: CHECKED },
			{
				title: "Using Discovery Mode in Spotify for Artists",
				publisher: "Spotify for Artists",
				href: SRC.dmHelp,
				checked: CHECKED,
			},
			{
				title: "Apple's full letter to artists on Apple Music streaming payouts",
				publisher: "9to5Mac, reproducing Apple's letter to artists",
				href: SRC.apple,
				checked: CHECKED,
			},
			{
				title: "Apple will pay artists more to have a spatial audio version on Apple Music",
				publisher: "TechCrunch, quoting Apple's note to labels",
				href: SRC.spatial,
				checked: CHECKED,
			},
			{ title: "Fan-powered Royalties", publisher: "SoundCloud Help Center", href: SRC.scHelp, checked: CHECKED },
			{
				title: "A Complete Guide on How Artists Get Paid From Streaming",
				publisher: "SoundCloud",
				href: SRC.scGuide,
				checked: CHECKED,
			},
			{
				title:
					"Universal Music Group and Deezer to launch the first comprehensive artist centric music streaming model",
				publisher: "Deezer Newsroom",
				href: SRC.deezerUmg,
				checked: CHECKED,
			},
			{
				title: "Deezer and Sacem to explore artist centric streaming model for publishing rights",
				publisher: "Deezer Newsroom",
				href: SRC.deezerSacem2023,
				checked: CHECKED,
			},
			{
				title:
					"Deezer and Sacem partner for fairer remuneration of publishing rights with the artist centric streaming model",
				publisher: "Deezer Newsroom",
				href: SRC.deezerAcps,
				checked: CHECKED,
			},
		],
	},
	{
		name: "Law and regulators",
		items: [
			{
				title: "§ 385.21 Royalty rates and calculations",
				publisher: "Title 37 of the Code of Federal Regulations, eCFR",
				href: SRC.cfr,
				checked: CHECKED,
			},
			{
				title: "17 U.S.C. §115",
				publisher: "Legal Information Institute, Cornell Law School",
				href: SRC.usc,
				checked: CHECKED,
			},
			{ title: "DSP Audits", publisher: "The Mechanical Licensing Collective", href: SRC.mlcAudits, checked: CHECKED },
			{
				title:
					"The MLC Holds Annual Membership Meeting: Highlights More Than $4.2 Billion in Total Royalties Distributed and Announces Date of First Monthly Market Share Distribution",
				publisher: "The Mechanical Licensing Collective",
				href: SRC.mlcMeeting,
				checked: CHECKED,
			},
			{
				title: "Music and streaming: Final report",
				publisher: "UK Competition and Markets Authority",
				href: SRC.cma,
				checked: CHECKED,
			},
			{
				title: "Directive 2014/26/EU on collective management of copyright",
				publisher: "European Union, EUR-Lex",
				href: SRC.crmDirective,
				checked: CHECKED,
			},
		],
	},
	{
		name: "FORA",
		items: [
			{ title: "The FORA protocol reference", publisher: "FORA documentation", href: SRC.proto, checked: CHECKED },
			{
				title: "Licensing terms",
				publisher: "FORA documentation",
				href: "/protocol/licensing-terms/",
				checked: CHECKED,
			},
			{
				title: "Transaction flow",
				publisher: "FORA documentation",
				href: "/protocol/transaction-flow/",
				checked: CHECKED,
			},
			{
				title: "Extension: fora-music-v1",
				publisher: "FORA documentation",
				href: "/protocol/ext-music/",
				checked: CHECKED,
			},
		],
	},
];
