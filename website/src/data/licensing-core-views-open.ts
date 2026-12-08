import { RSL_NS, type Standard, type View } from "./licensing-core-views-types";

// The views of the licenses cc-by, cc-by-nc-sa and mit.
export const VIEWS_OPEN: Record<string, Record<Standard["id"], View>> = {
	"cc-by": {
		rsl: {
			file: `<rsl ${RSL_NS}>
  <content url="/photos/harbor.jpg">
    <license>
      <permits type="usage">all</permits>
      <payment type="attribution">
        <standard>https://creativecommons.org/licenses/by/4.0/</standard>
      </payment>
      <legal type="disclaimer">as-is no-warranty</legal>
    </license>
  </content>
</rsl>`,
			rows: [
				{
					status: "differs",
					text: '`all`, RSL\'s widest usage token, means "any automated processing", narrower than copying and sharing by people. Those rights come from the CC BY license that `<standard>` names.',
				},
				{
					status: "linked",
					text: "No token for adaptation. Remixing and building on the work rest on the CC BY license alone.",
				},
				{ status: "maps", text: 'No `<permits type="user">`, so any user, commercial or not.' },
				{ status: "maps", text: 'No `<permits type="geo">`, so worldwide. `attribution` asks for credit, not money.' },
				{
					status: "maps",
					text: '`<payment type="attribution">` requires "visible credit and a functional link to the original source". Linking the license and noting changes are CC BY duties.',
				},
				{
					status: "maps",
					text: 'RSL states the disclaimer in the XML: `<legal type="disclaimer">as-is no-warranty</legal>`.',
				},
			],
			takeaway:
				"The RSL specification uses CC BY as its own `<standard>` example. The credit and the disclaimer are in the XML; the rights to copy and adapt are in the license it names.",
		},
		comp: {
			file: `{
  "id": "harbor-photo",
  "seller": "photos.example",
  "licenseurl": "https://creativecommons.org/licenses/by/4.0/",
  "citation": 1,
  "scope": {
    "ause": 0,
    "pricetype": 3,
    "unitprice": 0,
    "cur": "USD",
    "ctype": [2],
    "image": [{ "title": ["Harbor at dawn"], "author": ["J. Doe"] }]
  }
}`,
			rows: [
				{
					status: "linked",
					text: "A package has no field for permitted functions. The AI system names its intended `function` in the request, and the license at `licenseurl` decides.",
				},
				{ status: "linked", text: "No field for adaptation. Remixing rests on the CC BY text at `licenseurl`." },
				{ status: "maps", text: "`ause` 0 (commercial) allows commercial use." },
				{
					status: "maps",
					text: "CoMP has no free price type, so free is `pricetype` 3 (flat) at `unitprice` 0. No `country` is listed.",
				},
				{
					status: "maps",
					text: "`citation` 1 says the content owner must be cited, and the image's `author` field names J. Doe. Linking the license and noting changes are CC BY duties.",
				},
				{ status: "linked", text: "No warranty field. The disclaimer is in the CC BY text at `licenseurl`." },
			],
			takeaway:
				"The package names CC BY, requires the credit and allows commercial use. The rights to copy and adapt, and the disclaimer, are in the license text.",
		},
	},

	"cc-by-nc-sa": {
		rsl: {
			file: `<rsl ${RSL_NS}>
  <content url="/photos/harbor.jpg">
    <license>
      <permits type="usage">all</permits>
      <permits type="user">non-commercial</permits>
      <payment type="attribution">
        <standard>https://creativecommons.org/licenses/by-nc-sa/4.0/</standard>
      </payment>
    </license>
  </content>
</rsl>`,
			rows: [
				{
					status: "differs",
					text: '`all` means "any automated processing", narrower than copying and adapting by people. Those rights come from the CC BY-NC-SA license that `<standard>` names.',
				},
				{
					status: "differs",
					text: '`<permits type="user">non-commercial</permits>` is a user class, defined as "Non-commercial purposes" and applied to "the entity or operational context responsible for the automated use". CC BY-NC-SA tests the purpose of each use.',
				},
				{ status: "linked", text: "No share-alike element." },
				{ status: "maps", text: '`<payment type="attribution">`: visible credit and a functional link.' },
				{ status: "maps", text: 'No `<permits type="geo">`, so worldwide. `attribution` asks for credit, not money.' },
				{
					status: "linked",
					text: 'RSL defines `non-commercial` in three words, "Non-commercial purposes". The CC definition is in the license that `<standard>` names.',
				},
			],
			takeaway:
				"The credit and the license URL carry over, and share-alike travels with the URL. Non-commercial shifts meaning: RSL classifies the entity responsible for the use, CC tests the purpose of each use.",
		},
		comp: {
			file: `{
  "id": "harbor-photo-nc",
  "seller": "photos.example",
  "licenseurl": "https://creativecommons.org/licenses/by-nc-sa/4.0/",
  "citation": 1,
  "scope": {
    "ause": 1,
    "pricetype": 3,
    "unitprice": 0,
    "cur": "USD",
    "ctype": [2]
  }
}`,
			rows: [
				{
					status: "linked",
					text: "No field for permitted functions. Copying and adapting rest on the license at `licenseurl`.",
				},
				{
					status: "maps",
					text: "`ause` 1 (non-commercial) states the kind of use allowed. CoMP gives the value a label and no definition.",
				},
				{ status: "linked", text: "No share-alike field." },
				{
					status: "maps",
					text: "`citation` 1 says the content owner must be cited. How to credit, and the link to the license, are in the CC text.",
				},
				{ status: "maps", text: "Free is `pricetype` 3 (flat) at `unitprice` 0. No `country` is listed." },
				{ status: "linked", text: "The CC definition of non-commercial is at `licenseurl`." },
			],
			takeaway:
				"`ause` 1 states non-commercial as a kind of use, as CC does. Share-alike exists only in the license text.",
		},
	},

	mit: {
		rsl: {
			file: `<rsl ${RSL_NS}>
  <content url="/code/parser.tar.gz">
    <license>
      <permits type="usage">all</permits>
      <payment type="free">
        <standard>https://opensource.org/license/mit</standard>
      </payment>
      <legal type="disclaimer">as-is no-warranty no-liability</legal>
    </license>
  </content>
</rsl>`,
			rows: [
				{
					status: "differs",
					text: '`all` means "any automated processing", narrower than using, merging, selling and sublicensing. Those rights come from the MIT license that `<standard>` names.',
				},
				{ status: "maps", text: '`<payment type="free">` with no `<permits type="user">`: free, to anyone.' },
				{
					status: "linked",
					text: "No notice element. RSL's `attribution` is a credit and a link, not a notice kept in copies.",
				},
				{
					status: "maps",
					text: 'RSL states the disclaimer in the XML: `<legal type="disclaimer">as-is no-warranty no-liability</legal>`.',
				},
			],
			takeaway:
				"The XML says free, to anyone, as is. The grant itself and the notice duty are in the MIT text that `<standard>` names.",
		},
		comp: {
			file: `{
  "id": "parser-source",
  "seller": "code.example",
  "licenseurl": "https://opensource.org/license/mit",
  "citation": 0,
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
					text: "No field for permitted functions. Using, merging, selling and sublicensing rest on the MIT text at `licenseurl`.",
				},
				{
					status: "maps",
					text: "Free is `pricetype` 3 (flat) at `unitprice` 0. A package has no field that limits who may use it.",
				},
				{
					status: "linked",
					text: "No notice field. `citation` is about citing the content owner, not keeping a notice in copies, and this package sets it to 0.",
				},
				{ status: "linked", text: "No warranty field. The disclaimer is in the MIT text at `licenseurl`." },
			],
			takeaway:
				"The fields say free, for commercial use. The grant, the notice and the disclaimer are all at `licenseurl`.",
		},
	},
};
