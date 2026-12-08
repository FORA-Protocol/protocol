import { RSL_NS, type Standard, type View } from "./licensing-core-views-types";

// The views of the licenses blanket, dataset and design.
export const VIEWS_CATALOG: Record<string, Record<Standard["id"], View>> = {
	blanket: {
		rsl: {
			file: `<rsl ${RSL_NS}>
  <content url="/catalog/">
    <license>
      <payment type="purchase">
        <standard>https://society.example/license/MR-7741</standard>
        <amount currency="USD">500.00</amount>
      </payment>
    </license>
  </content>
</rsl>`,
			rows: [
				{
					status: "maps",
					text: "`<standard>` names the society's license. A client that accepts it gains access to all content whose RSL licenses name the same URL.",
				},
				{
					status: "none",
					text: "RSL has no digest, so the document at the URL can change after the agent agrees to it.",
				},
				{ status: "maps", text: '`<payment type="purchase">` with `<amount>`.' },
				{
					status: "differs",
					text: 'The XML restricts no use and leaves that to the society\'s document. RSL considers "only licensing terms defined in the RSL namespace" and has no rule for a conflict with the document that `<standard>` names.',
				},
			],
			takeaway:
				"RSL built `<standard>` for shared frameworks like this one: accept it once, and every file naming the URL is covered. RSL can't pin which version of the document the agent accepted.",
		},
		comp: {
			file: `{
  "id": "society-mr-7741",
  "seller": "society.example",
  "licenseurl": "https://society.example/license/MR-7741",
  "scope": {
    "ause": 5,
    "pricetype": 3,
    "unitprice": 500.0,
    "cur": "USD"
  }
}`,
			rows: [
				{ status: "maps", text: "`ause` 5 (BYO License): the terms are the ones at `licenseurl`." },
				{
					status: "none",
					text: "`licenseurl` has no digest, so the document can change after the agent agrees to it.",
				},
				{ status: "maps", text: "`pricetype` 3 (flat) at `unitprice` 500." },
				{
					status: "none",
					text: "The package states only the license and the price, and CoMP has no rule for a field that contradicts the license.",
				},
			],
			takeaway: "`ause` 5 is CoMP's value for this case. Like RSL, CoMP can't pin the document.",
		},
	},

	dataset: {
		rsl: {
			file: `<rsl ${RSL_NS}>
  <content url="/datasets/coastal-survey/">
    <license>
      <permits type="usage">ai-train ai-input</permits>
      <permits type="user">education non-commercial</permits>
      <payment type="subscription">
        <custom>https://data.example/institutions/join</custom>
      </payment>
    </license>
    <terms>https://data.example/license/institutional</terms>
  </content>
</rsl>`,
			rows: [
				{
					status: "differs",
					text: '`<payment type="subscription">` with `<custom>`: your licensing page decides who subscribes.',
				},
				{ status: "maps", text: '`<permits type="usage">ai-train ai-input</permits>`.' },
				{
					status: "differs",
					text: '`<permits type="user">education non-commercial</permits>`. `education` means "Educational use in schools or universities"; `non-commercial` is the nearest token to a non-profit, and names a purpose, not a kind of organization.',
				},
				{ status: "linked", text: "No quota element for seats." },
				{
					status: "linked",
					text: "No share-alike element. `<standard>` would name the dataset's license, not the one for trained models.",
				},
			],
			takeaway:
				"The AI uses map token for token, and the user list comes close. The ten-seat limit and the share-alike duty on trained models are only in the license that `<terms>` links.",
		},
		comp: {
			file: `{
  "id": "coastal-survey",
  "seller": "data.example",
  "licenseurl": "https://data.example/license/institutional",
  "scope": {
    "scope": 0,
    "ause": 2,
    "pricetype": 3,
    "unitprice": 0,
    "max": 1,
    "ctype": [0]
  }
}`,
			rows: [
				{
					status: "differs",
					text: "No package field names the buyer. The AI system's request carries `lid`, the license ID it holds from its subscription.",
				},
				{ status: "linked", text: "No field for permitted functions." },
				{
					status: "differs",
					text: "`ause` takes one value, here 2 (educational), so non-profit use can't be added beside it.",
				},
				{
					status: "differs",
					text: "`max` 1 says a limit exists. CoMP defines it as a limit on crawling and sends the AI system to the license for the figure. Here the limit is on seats.",
				},
				{ status: "linked", text: "No share-alike field." },
			],
			takeaway:
				"One `ause` value, educational, stands in for two kinds of user. The seat limit is flagged; the AI uses and the duty on trained models are left to the license.",
		},
	},

	design: {
		rsl: {
			file: `<rsl ${RSL_NS}>
  <content url="/parts/bracket-v3.step">
    <!-- No RSL word for manufacturing -->
    <license>
      <prohibits type="usage">ai-all</prohibits>
      <payment type="purchase">
        <amount currency="USD">200.00</amount>
      </payment>
      <reporting type="audit"
                 profile="https://parts.example/reporting/production-runs"/>
    </license>
    <terms>https://parts.example/license/manufacture</terms>
  </content>
</rsl>`,
			rows: [
				{
					status: "linked",
					text: 'No usage token for manufacturing; RSL\'s usage tokens cover automated processing. `<prohibits type="usage">ai-all</prohibits>` rules out AI use.',
				},
				{ status: "linked", text: "No quota element for a unit count." },
				{
					status: "differs",
					text: '`<reporting type="audit">` requires "periodic or aggregate compliance reporting" under a profile you publish.',
				},
				{
					status: "linked",
					text: "`contribution` is a payment type, and the license's one `<payment>` is the purchase. RSL calls a second `<license>` a distinct term set, so it would not add to the first.",
				},
			],
			takeaway:
				"The fee and the reporting duty have an RSL form. Manufacturing, the 1,000-unit cap and the royalty above it are only in the license that `<terms>` links.",
		},
		comp: {
			file: `{
  "id": "bracket-v3",
  "seller": "parts.example",
  "licenseurl": "https://parts.example/license/manufacture",
  "reporturl": "https://parts.example/reports",
  "scope": {
    "ause": 0,
    "pricetype": 3,
    "unitprice": 200.0,
    "cur": "USD",
    "max": 1,
    "ctype": [5]
  }
}`,
			rows: [
				{
					status: "linked",
					text: "No field for permitted functions. CoMP's `function` list, like RSL's usage tokens, covers automated processing.",
				},
				{
					status: "differs",
					text: "`max` 1 says a limit exists. CoMP defines it as a limit on crawling and sends the AI system to the license for the figure. Here the limit is on units made.",
				},
				{
					status: "differs",
					text: "`reporturl` says where to send reports. What to report, and when, is in the license.",
				},
				{
					status: "linked",
					text: "A package has one `pricetype` and one `unitprice`. `pricetype` 4 (tiered) carries only a tier identifier in `pricetier`, and no field holds a royalty.",
				},
			],
			takeaway:
				"The package carries the price, a reporting address and a limit flag. Manufacturing and the royalty are in the license; CoMP describes content offered to AI systems.",
		},
	},
};
