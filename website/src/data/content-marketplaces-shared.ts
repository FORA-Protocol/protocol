// Helpers the content-marketplaces vendor pages share, so each page's copy is
// written against one definition of a link and of a source entry.

/** An inline link, for text that goes through set:html. */
export const a = (href: string, text: string) => `<a href="${href}">${text}</a>`;

/** A source entry for a page of the FORA documentation, as the numbered SourceList shows it. */
export const fora = (title: string, href: string) => ({
	title,
	publisher: "FORA documentation",
	href,
	checked: "2026-11-15",
});

/** The links a vendor page's closing buttons choose from. */
export const CLOSING_LINK = {
	whatIsFora: { href: "/getting-started/what-is-fora/", text: "What is FORA?" },
	ownMarketplace: { href: "/getting-started/existing-marketplace/", text: "Run your own marketplace" },
	licensingTerms: { href: "/protocol/licensing-terms/", text: "Licensing terms" },
	allMarketplaces: { href: "/resources/content-marketplaces/", text: "All content marketplaces" },
	cdnCost: { href: "/components/edge-function/deployment/", text: "What FORA takes on your CDN" },
};

/** The hub of the series; its vendor pages sit under it. */
export const HUB_HREF = "/resources/content-marketplaces/";
