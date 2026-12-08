import { RSL_NS, type Standard, type View } from "./licensing-core-views-types";

// The views of the licenses agpl, rsl and subscription.
export const VIEWS_COPYLEFT: Record<string, Record<Standard["id"], View>> = {
	agpl: {
		rsl: {
			file: `<rsl ${RSL_NS}>
  <content url="/code/server.tar.gz">
    <license>
      <permits type="usage">all</permits>
      <payment type="free">
        <standard>https://www.gnu.org/licenses/agpl-3.0.html</standard>
      </payment>
    </license>
  </content>
</rsl>`,
			rows: [
				{
					status: "differs",
					text: '`all` means "any automated processing", narrower than running, studying, modifying and sharing. Those rights come from the AGPL that `<standard>` names.',
				},
				{ status: "linked", text: "No share-alike element." },
				{ status: "linked", text: "No element for software offered over a network." },
				{ status: "linked", text: "No notice element." },
				{ status: "linked", text: "No element for a patent grant or termination." },
			],
			takeaway:
				"The XML names the AGPL and marks it free. The copyleft, the network clause and the notices exist only in the license it names.",
		},
		comp: {
			file: `{
  "id": "server-source",
  "seller": "code.example",
  "licenseurl": "https://www.gnu.org/licenses/agpl-3.0.html",
  "scope": {
    "ause": 0,
    "pricetype": 3,
    "unitprice": 0,
    "cur": "USD",
    "ctype": [0]
  }
}`,
			rows: [
				{
					status: "linked",
					text: "No field for permitted functions. Running, studying, modifying and sharing rest on the AGPL at `licenseurl`.",
				},
				{ status: "linked", text: "No share-alike field." },
				{ status: "linked", text: "No field for software offered over a network." },
				{ status: "linked", text: "No notice field." },
				{ status: "linked", text: "No field for a patent grant or termination." },
			],
			takeaway:
				"As in RSL, the package names the AGPL and prices it at zero. Every duty the AGPL imposes stays in its text.",
		},
	},

	rsl: {
		rsl: {
			file: `<rsl ${RSL_NS}>
  <content url="/articles/">
    <license>
      <permits type="usage">ai-input search</permits>
      <prohibits type="usage">ai-train</prohibits>
      <payment type="crawl">
        <amount currency="USD">0.05</amount>
      </payment>
    </license>
  </content>
</rsl>`,
			rows: [
				{
					status: "maps",
					text: '`<permits type="usage">ai-input search</permits>`. FORA registers RSL\'s six usage tokens unchanged.',
				},
				{ status: "maps", text: '`<prohibits type="usage">ai-train</prohibits>`.' },
				{
					status: "maps",
					text: '`<payment type="crawl">` with `<amount>`: a payment "every time the content is crawled".',
				},
				{
					status: "none",
					text: "A license has one `<payment>` with one type, and `attribution` is a type. A license priced per crawl can't also require credit in the XML.",
				},
			],
			takeaway:
				"This is the kind of license RSL was designed for, and three of its four clauses map. The credit is lost because RSL makes `attribution` a payment type, and the one payment here is the crawl fee.",
		},
		comp: {
			file: `{
  "id": "articles-ai",
  "seller": "news.example",
  "licenseurl": "https://news.example/license.xml",
  "citation": 1,
  "scope": {
    "scope": 1,
    "pricetype": 0,
    "unitprice": 0.05,
    "cur": "USD",
    "ctype": [0]
  }
}`,
			rows: [
				{
					status: "linked",
					text: "No field for permitted functions. `function`, with the same `ai-input` and `search` values, is what the AI system declares in its request; the license decides.",
				},
				{
					status: "linked",
					text: "No field prohibits a function. The ban on `ai-train` is in the license at `licenseurl`.",
				},
				{
					status: "differs",
					text: "`pricetype` 0 (per use) at `unitprice` 0.05. CoMP doesn't define one use, so a price per fetch and a price per answer read the same.",
				},
				{ status: "maps", text: "`citation` 1 beside a per-use price: CoMP can require credit on paid content." },
			],
			takeaway:
				"CoMP keeps the credit RSL loses, because `citation` is a field of its own. Which functions are allowed or banned stays in the license.",
		},
	},

	subscription: {
		rsl: {
			file: `<rsl ${RSL_NS}>
  <content url="/archive/">
    <license>
      <permits type="usage">ai-input ai-index</permits>
      <prohibits type="usage">ai-train</prohibits>
      <payment type="subscription">
        <custom>https://news.example/licensing/ai</custom>
      </payment>
      <reporting type="audit"
                 profile="https://news.example/licensing/ai/reporting/v1"
                 endpoint="https://news.example/licensing/ai/reports"/>
    </license>
    <terms>https://news.example/licensing/ai/terms</terms>
  </content>
</rsl>`,
			rows: [
				{
					status: "differs",
					text: "No field names a licensee. `<custom>` sends agents to the licensing page, or a License Server (the `server` attribute) issues the license to each client. The public file can state the offer, not one subscriber's terms.",
				},
				{
					status: "maps",
					text: '`subscription` is "Recurring payment for access". The file states no `<amount>`, so the fee stays private.',
				},
				{
					status: "maps",
					text: '`<permits type="usage">ai-input ai-index</permits>` and `<prohibits type="usage">ai-train</prohibits>`.',
				},
				{ status: "linked", text: "No quota element for a monthly cap." },
				{
					status: "differs",
					text: '`<reporting type="audit">` requires reports under a profile you publish. The 30-day window and the required fields are defined in that profile.',
				},
				{
					status: "linked",
					text: "`<terms>` links the general subscription terms, with no digest to pin them. Terms negotiated with one subscriber stay out of the public file.",
				},
			],
			takeaway:
				"The payment type and the uses map, and reporting is required, with its window and fields in a profile. The licensee and the cap aren't in the file.",
		},
		comp: {
			file: `{
  "id": "thistlecomb-2027-archive",
  "seller": "news.example",
  "licenseurl": "https://news.example/deals/thistlecomb-2027.pdf",
  "reporturl": "https://news.example/deals/reports",
  "scope": {
    "scope": 0,
    "ause": 0,
    "pricetype": 3,
    "licensedur": 365,
    "max": 1,
    "ctype": [0]
  }
}`,
			rows: [
				{
					status: "differs",
					text: "No package field names the buyer. The AI system's request carries `lid`, the license ID it holds from the deal.",
				},
				{
					status: "differs",
					text: "`pricetype` 3 (flat) with `licensedur` 365. The package states no `unitprice`, so the fee stays private.",
				},
				{ status: "linked", text: "No field for permitted or prohibited functions." },
				{
					status: "differs",
					text: "`max` 1 says a limit exists. CoMP defines it as a limit on crawling and sends the AI system to the license for the figure.",
				},
				{
					status: "differs",
					text: "`reporturl` says where to send reports. CoMP lists reporting as out of scope, so it has no field for the window or the report contents.",
				},
				{ status: "linked", text: "No field for liability, audit rights or renewal." },
			],
			takeaway:
				"`max` and `reporturl` show that a cap and a reporting duty exist. Their size, window and contents are in the deal document at `licenseurl`.",
		},
	},
};
