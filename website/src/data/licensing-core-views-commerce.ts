import { RSL_NS, type Standard, type View } from "./licensing-core-views-types";

// The views of the licenses stock, editorial and sync.
export const VIEWS_COMMERCE: Record<string, Record<Standard["id"], View>> = {
	stock: {
		rsl: {
			file: `<rsl ${RSL_NS}>
  <content url="/photos/7781.jpg">
    <!-- No RSL words for display, print or advertising -->
    <license>
      <prohibits type="usage">ai-all</prohibits>
      <payment type="purchase">
        <amount currency="USD">29.00</amount>
      </payment>
    </license>
    <terms>https://stock.example/license/standard</terms>
  </content>
</rsl>`,
			rows: [
				{
					status: "linked",
					text: 'RSL\'s usage tokens cover automated processing, and none means display, print or advertising. `<prohibits type="usage">ai-all</prohibits>` rules out AI use; other automated processing, such as `search`, stays permitted.',
				},
				{ status: "linked", text: "No token for selling the image as a product." },
				{ status: "linked", text: "No quota element for a print run." },
				{
					status: "maps",
					text: '`<payment type="purchase">`, a one-time payment, with `<amount>`. No `<permits type="geo">`, so worldwide.',
				},
				{ status: "linked", text: "`<terms>` links the license text, with no digest to pin it." },
			],
			takeaway:
				"The price maps, and `ai-all` keeps AI systems out. The uses, the ban on merchandise and the print run are only in the license that `<terms>` links.",
		},
		comp: {
			file: `{
  "id": "stock-7781",
  "seller": "stock.example",
  "licenseurl": "https://stock.example/license/standard",
  "scope": {
    "ause": 0,
    "pricetype": 3,
    "unitprice": 29.0,
    "cur": "USD",
    "max": 1,
    "ctype": [2],
    "image": [{ "title": ["Harbor crane at dusk"] }]
  }
}`,
			rows: [
				{
					status: "linked",
					text: "No field for permitted functions. CoMP's `function` list, like RSL's usage tokens, covers automated processing.",
				},
				{ status: "linked", text: "No field prohibits a use." },
				{
					status: "differs",
					text: "`max` 1 says a limit exists. CoMP defines it as a limit on crawling and sends the AI system to the license for the figure. Here the limit is on printed copies.",
				},
				{ status: "maps", text: "`pricetype` 3 (flat) at `unitprice` 29, with no `licensedur` and no `country` list." },
				{ status: "linked", text: "No field for trademark or sensitive-subject rules." },
			],
			takeaway:
				"The package carries the price and says a limit exists. What the buyer may do with the photo, and how many copies, are in the license.",
		},
	},

	editorial: {
		rsl: {
			file: `<rsl ${RSL_NS}>
  <content url="/photos/summit-0412.jpg">
    <!-- No RSL words for editorial use or for news organizations -->
    <license>
      <prohibits type="usage">ai-all</prohibits>
      <payment type="purchase">
        <amount currency="USD">150.00</amount>
      </payment>
    </license>
    <copyright type="organization">Example Agency</copyright>
    <terms>https://photos.example/license/editorial</terms>
  </content>
</rsl>`,
			rows: [
				{
					status: "linked",
					text: 'No usage token for editorial use. `<prohibits type="usage">ai-all</prohibits>` rules out AI use; other automated processing stays permitted.',
				},
				{
					status: "linked",
					text: 'No token for advertising or merchandise, and `<permits type="user">non-commercial</permits>` would shut out the news organizations this license is for.',
				},
				{
					status: "linked",
					text: "RSL's user tokens are `commercial`, `non-commercial`, `education`, `government` and `personal`. None means a news organization.",
				},
				{
					status: "differs",
					text: "`<copyright>` names Example Agency as the rights holder but imposes no duty to credit. The license's one `<payment>` is the purchase, so `attribution` can't be added.",
				},
				{ status: "linked", text: "`purchase` is a one-time payment, and RSL has no element for a term." },
			],
			takeaway:
				"The price and the rights holder are in the XML, and `ai-all` keeps AI systems out. The editorial use, the news-only licensee, the credit line and the one-year term are only in the license that `<terms>` links.",
		},
		comp: {
			file: `{
  "id": "summit-0412",
  "seller": "photos.example",
  "licenseurl": "https://photos.example/license/editorial",
  "citation": 1,
  "scope": {
    "pricetype": 3,
    "unitprice": 150.0,
    "cur": "USD",
    "licensedur": 365,
    "ctype": [2],
    "image": [{ "title": ["Summit arrivals"], "author": ["J. Doe / Example Agency"] }]
  }
}`,
			rows: [
				{ status: "linked", text: "No field for permitted functions." },
				{
					status: "linked",
					text: 'No field prohibits a use. `ause` 1 (non-commercial) is a different restriction from "no advertising or merchandise".',
				},
				{
					status: "linked",
					text: '`ause` takes one value: commercial, non-commercial, educational, government, personal, BYO License or other. None names news organizations, and "other" would say nothing, so the package omits `ause`.',
				},
				{
					status: "maps",
					text: '`citation` 1, and the image\'s `author` field carries the credit "J. Doe / Example Agency".',
				},
				{ status: "maps", text: "`licensedur` 365: the license runs 365 days from delivery." },
			],
			takeaway:
				"CoMP states the credit line and the one-year term in fields, where RSL leaves both to the linked license. Editorial use and the news-only licensee stay in the license.",
		},
	},

	sync: {
		rsl: {
			file: `<rsl ${RSL_NS}>
  <content url="/tracks/harbor-lights.wav">
    <!-- No RSL words for sync, broadcast or streaming -->
    <license>
      <prohibits type="usage">ai-all</prohibits>
      <permits type="user">commercial</permits>
      <permits type="geo">GB IE</permits>
      <payment type="purchase">
        <amount currency="EUR">450.00</amount>
      </payment>
    </license>
    <copyright type="organization">Example Records</copyright>
    <terms>https://label.example/licenses/sync-tv.pdf</terms>
  </content>
</rsl>`,
			rows: [
				{
					status: "linked",
					text: "No usage token for sync, broadcast or streaming. RSL's usage tokens cover automated processing.",
				},
				{
					status: "differs",
					text: '`<prohibits type="usage">ai-all</prohibits>` rules out AI training and every other AI use, wider than the clause. No token means advertising.',
				},
				{
					status: "differs",
					text: '`<permits type="user">commercial</permits>` covers the production company. No user token means a broadcaster.',
				},
				{
					status: "maps",
					text: '`<permits type="geo">GB IE</permits>`, in ISO 3166-1 alpha-2 codes, as FORA writes them.',
				},
				{ status: "linked", text: "`purchase` is a one-time payment, and RSL has no element for a term." },
				{ status: "linked", text: "No quota element for a count of productions." },
				{ status: "linked", text: "No element for a cue sheet." },
				{ status: "differs", text: "`<copyright>` names the rights holder but imposes no duty to show the ℗ line." },
				{
					status: "linked",
					text: 'No element for these terms. RSL calls the `<terms>` document "supplemental legal information", not the authority a `REFERENCE_ONLY` term makes it.',
				},
			],
			takeaway:
				"The territory maps, and `<copyright>` names the label. Sync, the three-year term, the production limit and the cue sheet are only in the document that `<terms>` links.",
		},
		comp: {
			file: `{
  "id": "harbor-lights-sync",
  "seller": "label.example",
  "licenseurl": "https://label.example/licenses/sync-tv.pdf",
  "citation": 1,
  "scope": {
    "ause": 0,
    "pricetype": 3,
    "unitprice": 450.0,
    "cur": "EUR",
    "country": [826, 372],
    "licensedur": 1095,
    "max": 1,
    "ctype": [3],
    "audio": [{ "title": ["Harbor Lights"], "author": ["Example Records"] }]
  }
}`,
			rows: [
				{
					status: "linked",
					text: "No field for permitted functions. CoMP's `function` list, like RSL's usage tokens, covers automated processing.",
				},
				{ status: "linked", text: "No field prohibits a use." },
				{
					status: "differs",
					text: "`ause` 0 (commercial) fits the production company. No `ause` value means a broadcaster.",
				},
				{
					status: "maps",
					text: "`country` 826 and 372, the numeric codes for the United Kingdom and Ireland. The spec types `country` as integers and describes alpha-2 codes; this package follows the type.",
				},
				{ status: "maps", text: "`licensedur` 1095: three years, counted in days from delivery." },
				{
					status: "differs",
					text: "`max` 1 says a limit exists. CoMP defines it as a limit on crawling and sends the AI system to the license for the figure. Here the limit is on productions.",
				},
				{ status: "linked", text: "No field for a cue sheet." },
				{
					status: "differs",
					text: "`citation` 1, with Example Records in the audio's `author` field. The ℗ line is in the document.",
				},
				{
					status: "differs",
					text: "`licenseurl` links the document. `ause` 5 (BYO License) would refer the AI system to its terms, but `ause` holds one value, and this package uses it for commercial.",
				},
			],
			takeaway:
				"Territory and term are fields. The uses, the production limit and the cue sheet are in the document at `licenseurl`.",
		},
	},
};
