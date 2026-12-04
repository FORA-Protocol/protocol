import { link as a, cites as h, statusTag } from "../lib/resource-markup";

export const HREF = "/resources/web-bot-auth/";
export const IMG = "/resources/web-bot-auth";
export const ID = "/resources/agent-identity/";
const c = (s: string) => `<code>${s}</code>`;

// The two sources a PullQuote links; the rest are in SOURCES.
export const S = {
	draft01: "https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.txt",
	eff: "https://www.eff.org/deeplinks/2026/06/free-and-open-web-under-attack-ietf",
};

export const HOW = [
	{
		text: h(
			"The agent's operator creates a key pair. The private key stays with the agent. The public key goes into the key directory, a small file on the operator's website [1].",
		),
	},
	{
		text: h(
			`The agent signs each request and adds three headers. ${c("Signature-Agent")} names its website. ${c("Signature-Input")} lists what the signature covers, which key made it and when it expires. ${c("Signature")} carries the signature itself [1].`,
		),
	},
	{
		text: h(
			`To cover the body, the agent also sends ${c("Content-Digest")}, a hash of the body, and signs it with the rest. A changed body no longer matches its hash, and a changed hash breaks the signature [1, 2].`,
		),
	},
	{
		text: h(
			`Your site, or your CDN, fetches the key directory from the website ${c("Signature-Agent")} names, takes the key with the matching ID and checks the signature. If it verifies, a key that website publishes signed the request, and nothing the signature covers was changed on the way [1, 2].`,
		),
	},
];

export const KEY_DIRECTORY = {
	tag: "What is a key directory?",
	text: h(
		`A small file on the agent's website, usually at ${c("/.well-known/http-message-signatures-directory")}, listing the public keys the agent signs with. Whoever controls the website controls the file, so the website stands behind the keys. The website's address is the agent's identity: the keys in the file can change, and sites still recognize the agent [1].`,
	),
};

export const TAKEAWAY =
	"Web Bot Auth tells you which website an agent signs for, and only a holder of that website's keys can sign in its name. It's for agents that want to be known, and they're the ones you can sell to. A bot that wants to stay hidden simply doesn't sign.";

export const WHY = [
	{
		title: "You can set terms per agent.",
		text: h("Sell to it, slow it down, serve it differently or refuse it, by its website's address [1]."),
	},
	{
		title: "You know who you're dealing with.",
		text: h(
			"Anyone can type a user agent, and a cloud IP address is shared by everyone who rents from that cloud [1]. A signature names the website behind the agent.",
		),
	},
	{
		title: "A leaked signature expires.",
		text: h(
			"A signature works only at the site it was made for, and only until it expires: at most a day by the draft's advice, and often a minute [1, 12]. Cover the path and a hash of the body, and it fits one request. A leaked password or API key works wherever it's accepted until someone revokes it.",
		),
	},
	{
		title: "A page you sell stays sold to one buyer.",
		text: h(
			"On FORA, the link to a sold page works only for the agent that holds the buyer's key, so a copied link fetches nothing [7].",
		),
	},
	{
		title: "No passwords or API keys to issue.",
		text: h(
			'An agent can open an account on its first signed request, with no sign-up form. You keep only public keys, and a public key can\'t sign anything [1, 2]. The draft calls a secret shared with every site "impractical to scale" and "insecure, as key rotation is challenging" [1].',
		),
	},
	{
		title: "It doesn't cover the crawlers in your licensing talks.",
		text: h(
			`GPTBot, ClaudeBot, PerplexityBot and Googlebot don't sign [13, 14, 15, 16]. Hidden crawlers stay hidden too. For those, robots.txt, IP lists and contracts remain the tools. ${a("/resources/ai-crawlers/", "How to control which bots get in →")}`,
		),
	},
];

export const SIGNERS = [
	[
		"OpenAI",
		`ChatGPT Work's Cloud browser, as ${c("https://chatgpt.com")}`,
		statusTag("live"),
		h("OpenAI's allowlisting guide; its key directory answers [17]"),
	],
	[
		"Google",
		`Some Google-Agent requests, as ${c("https://agent.bot.goog")}`,
		statusTag("experimental"),
		h('"We don\'t sign every request of a particular agent" [13]'),
	],
	[
		"Cloudflare",
		"Its own fetchers, among them Browser Run, its crawler and AI Search",
		statusTag("live"),
		h("Cloudflare's docs; Cloudflare Radar's bot directory [18, 19]"),
	],
	[
		"Exa",
		"ExaSearchBot and ExaUser",
		statusTag("live"),
		h('"Every ExaSearchBot request is cryptographically signed"; ExaUser is listed on Radar [19, 20]'),
	],
	[
		"Browserbase",
		"Hosted browsers, for accounts Browserbase enables",
		statusTag("closed-beta"),
		h('"Contact Browserbase to enable Web Bot Auth for your account" [21]'),
	],
	[
		"Shopify",
		"Cloudsurf, its agent browser for Sidekick",
		statusTag("live"),
		h("Listed on Radar, with a key directory that answers [19]"),
	],
	[
		"Amazon",
		"Bedrock AgentCore Browser, when the customer turns it on",
		statusTag("preview"),
		h('"The feature is disabled by default and must be explicitly enabled" [22]'),
	],
];
export const NON_SIGNERS = h(
	"The rest don't sign, the large training and search crawlers among them. OpenAI's GPTBot, OAI-SearchBot and ChatGPT-User, Googlebot, Anthropic's ClaudeBot, Claude-User, Claude-SearchBot and its hosted browser Claude-Agent, and Perplexity's PerplexityBot and Perplexity-User identify themselves by user agent, reverse DNS and published IP lists [13, 14, 15, 16, 19, 23, 24].",
);

export const KEY_FACTS = [
	{
		value: "2.3%",
		text: h(
			"Of the agent sessions Arkose Labs judged legitimate carried a verified signature, on login, registration and checkout pages, Q3 2026. Arkose's own data [26]",
		),
	},
	{
		value: "78.4%",
		text: h('Of ChatGPT agent\'s sessions were signed in the same report, "the only agent that signed at scale" [26]'),
	},
	{
		value: "12 of 41",
		text: h(
			"Bots in Cloudflare Radar's AI crawler category can sign. GPTBot, ClaudeBot, Amazonbot and Meta's crawlers aren't among them [19]",
		),
	},
];

export const CAUTIONS = [
	{
		text: h(
			'A taken-over domain passes. Resolving the directory shows that "Whoever controls that URL says this key signs for it". The draft adds: "It does not say that the operator of that URL is honest" [1].',
		),
	},
	{
		text: h(
			`A registry speaks for many agents. A registry can give each agent its own subdomain and key directory, such as ${c("agent-x.registry.example")}, so each agent keeps an identity of its own and sites can tell them apart [31]. The registry holds or publishes all of those keys, so a breach there hits every agent at once: "a compromised registry could already impersonate every agent in its custody" [8]. FORA's Identity Service is such a registry [8].`,
		),
	},
];

export const ASK_CDN = [
	{
		title: "Do you verify Web Bot Auth signatures, and whose?",
		text: h(
			"Cloudflare verifies bots that registered their key directory with it [12]. AWS WAF labels each signed request verified, invalid, expired or unknown [27]. Akamai, HUMAN and Vercel verify ChatGPT's cloud browser, by OpenAI's guide [28], and DataDome verifies bots that apply through its form [29].",
		),
	},
	{
		title: "Can our rules treat signed, unsigned and failed requests differently?",
		text: h(
			'AWS WAF lets a custom rule act on its label [27]. Shopify, for one, gives bots that don\'t sign "the strictest limits" [30].',
		),
	},
	{
		title: "Will our bot rules let FORA buyers through?",
		text: h(
			"Cloudflare's built-in check reads the format used before the working group adopted the draft, and rejects the adopted format FORA uses. On Cloudflare, FORA's own edge function does the check [12].",
		),
	},
];
export const ASK_TEAM = [
	{ title: "Which of our pages are for sale?", text: "Only those need a signature check. Open pages stay open." },
	{
		title: "Where would FORA's edge function run?",
		text: h("It's a drop-in on Cloudflare Workers, Fastly Compute and Lambda@Edge [7]."),
	},
];

export const FORA_STEPS = [
	{
		text: h(
			'The identity is the domain. An agent is the host that serves its key directory: "If you control the domain, you control the key." A subdomain is a different party [5].',
		),
	},
	{
		text: h(
			"Registration carries no password or API key, because the signature is the credential. The Exchange reads who is registering from the verified signature alone [9].",
		),
	},
	{
		text: h(
			'Each signature covers more than the minimum: the method, the full address, a digest of the body and a one-time random value. It lives a few minutes. A request that fails the check is rejected, with "No fallback, no degraded mode" [5].',
		),
	},
	{ text: h("The account belongs to the domain, and a key rotation keeps it [5].") },
	{ text: h("The signed link names the buyer's key, and FORA's edge function on your CDN checks it [7].") },
];

export const ENG_SIGN = [
	h(
		'Send <code>Signature-Agent</code> as a dictionary and cover your member: <code>("@authority" "signature-agent";key="sig1")</code>. Draft -01 says "Signers MUST send the dictionary form" [1].',
	),
	h(
		"The member's value changed between drafts. In -00 it's an origin, and the verifier looks up the well-known path there. In -01 it's the URL of your key set, and a verifier \"fetches that URL directly\" [1, 4].",
	),
	h(
		"Cloudflare's verifier accepts the earlier quoted-string form, <code>\"https://signature-agent.test\"</code>. It fails the dictionary form and the <code>key</code> component parameter [12]. Draft -01 lets a verifier accept the string form but doesn't require it [1].",
	),
	h(
		'Google sends <code>g="https://agent.bot.goog"</code>, a dictionary naming its origin, which is the form of draft -00. OpenAI sends the string <code>"https://chatgpt.com"</code> [4, 13, 17].',
	),
	h(
		"Set <code>tag=\"web-bot-auth\"</code>, <code>created</code> and <code>expires</code>, at most 24 hours apart by the draft's recommendation. Set <code>keyid</code> to the key's base64url JWK SHA-256 thumbprint (RFC 7638; RFC 8037 Appendix A.3 for Ed25519) [1].",
	),
	h(
		'Cover <code>@authority</code> or <code>@target-uri</code>. A signature over <code>@authority</code> alone "verifies against any method, path, or body sent to that authority until it expires" [1].',
	),
	h(
		'To narrow it, also cover <code>@method</code> and <code>@path</code> or <code>@target-uri</code>, and send and cover <code>Content-Digest</code> for a body. The draft sets no nonce rule. Cloudflare says "there is currently no nonce validation" and, of <code>expires</code>, "A minute is often sufficient" [1, 12].',
	),
	h(
		'Algorithms should be registered in the HTTP Message Signatures algorithm registry, and the draft\'s test vectors use Ed25519 and RSA-PSS with SHA-512. Cloudflare "accepts all valid Ed25519 keys found in your key directory" [1, 12].',
	),
	h(
		"Serve the directory over https as a JWK Set. At the well-known path its media type must be <code>application/http-message-signatures-directory+json</code> [1].",
	),
	h(
		'Sign the response once per key over <code>"@authority";req</code> and <code>content-digest</code>. The draft recommends it, and Cloudflare requires it before it registers a directory [1, 12].',
	),
	h(
		'Rotate in three steps: add the new key before you use it, keep the old one until it expires, then remove it, so "the directory\'s cache lifetime bounds how long a removed key keeps verifying". The draft "defines no revocation" [1].',
	),
];
export const ENG_VERIFY = [
	h(
		"Fetch the member's URL over https, accept only a 200 and follow no redirects. Guard the fetch against server-side request forgery. Attach no policy to the URL until a key from it verifies the signature [1].",
	),
	h('"Key lookup MUST be keyed on the (URL, key) pair, not on the key alone" [1].'),
	h(
		'Cache the directory under normal HTTP caching rules and refresh it when it goes stale. A failed fetch "MUST NOT evict a cached entry", and failed lookups should stay cached five minutes at most [1].',
	),
	h(
		'To ask for a signature, send <code>Accept-Signature</code>, usually with a 403. A signature or nonce used more often than your policy allows can get a 429. Whether to require nonces "is deployment policy" [1].',
	),
];
export const ENG_FORA = [
	h(
		"FORA signs the profile of draft -00, the one the working group adopted on September 1, 2026. A -00 verifier checks a FORA signature without knowing FORA, and ignores the members FORA adds to its directory [4, 5].",
	),
	h(
		"Its <code>Signature-Agent</code> is a dictionary naming the signer's https origin, such as <code>sig1=\"https://research.example\"</code>, covered with the <code>key</code> parameter. Cloudflare's verifier rejects that form [5, 12].",
	),
	h(
		"On every FORA call the signature also covers <code>@method</code>, <code>@target-uri</code>, <code>content-digest</code> and <code>authorization</code>, sent empty when there's no token. It carries a fresh 64-byte random <code>nonce</code> [5].",
	),
	h(
		'The lifetime is "a few minutes", and the docs\' example uses 300 seconds. A FORA verifier that keeps a replay store refuses a signature it has already accepted [5].',
	),
	h(
		"A FORA directory must be signed. Each key is Ed25519 and carries <code>not_before</code> and <code>not_after</code>. A FORA verifier follows only members of -00's default <code>directory</code> type, so it ignores a <code>jwks_uri</code> or <code>cimd</code> member [5].",
	),
	h(
		"A directory may name a <code>revocation_url</code>. FORA verifiers poll it every 300 seconds, with 10% jitter, and each list revokes only its own keys [5].",
	),
	h(
		"In Web Bot Auth the identity is the directory's URL. FORA narrows it to the host, and a subdomain is a different party [5].",
	),
	h(
		"A signed link names the thumbprint of the buyer's key. The buyer sends its public key with the fetch, so the edge function checks the link, the thumbprint and the signature without fetching the buyer's directory [7].",
	),
	h(
		'An agent on its own domain holds its own key. On FORA\'s Identity Service, the service creates the key, "keeps the private key in its key store" and signs for the agent [8].',
	),
	h(
		'The docs name the cost of custody: "a compromised registry could already impersonate every agent in its custody" [8].',
	),
	h(
		'The Identity Service gives "One developer, one subdomain, one key". The subdomain is random and "leaks no identity", and it\'s the same at every Exchange, so Exchanges can link one developer\'s requests across them [1, 8].',
	),
];

// Quoted verbatim from draft -01, with its RFC 8792 line wrapping.
export const SIGNED_REQUEST_NOTE = h("A signed request, from draft -01's Ed25519 test vector (Appendix E.2.1) [1]:");

export const SIGNED_REQUEST = String.raw`NOTE: '\' line wrapping per RFC 8792

Signature-Agent: sig2="https://signature-agent.test"
Signature-Input: sig2=("@authority" "signature-agent";key="sig2")\
 ;created=1735689600\
 ;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"\
 ;alg="ed25519"\
 ;expires=4889289600\
 ;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA=="\
 ;tag="web-bot-auth"
Signature: sig2=:CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==:`;

export const DIRECTORY_NOTE = h("A directory request and response, from draft -01, Section 5.5.1 [1]:");

export const DIRECTORY = `GET /.well-known/http-message-signatures-directory HTTP/1.1
Host: example.com
Accept: application/http-message-signatures-directory+json

HTTP/1.1 200 OK
Content-Type: application/http-message-signatures-directory+json
Cache-Control: max-age=86400
{
  "keys": [{
    "kty": "OKP",
    "crv": "Ed25519",
    "kid": "NFcWBst6DXG-N35nHdzMrioWntdzNZghQSkjHNMMSjw",
    "x": "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs",
    "use": "sig",
    "nbf": 1712793600,
    "exp": 1715385600
  }]
}`;

export const FAQ = [
	{
		q: "Do I need Cloudflare, or any one vendor, to check signatures?",
		a: h(
			"No. The key directory sits on the agent's domain, and any site or vendor can check it by the draft's rules [1]. Each verifier decides which agents it knows. Cloudflare's checks the directories registered with it [12].",
		),
	},
	{
		q: "Why not use OAuth instead?",
		a: h(
			`Use OAuth for what the agent may do. Web Bot Auth says which website is asking and carries no permissions; an OAuth token carries them [1, 43]. ${a(ID, "How the two fit together →")}`,
		),
	},
	{
		q: "Does requiring signatures affect search?",
		a: h(
			"Googlebot doesn't sign, and Google tells sites to keep relying on IP addresses, reverse DNS and user agents alongside Web Bot Auth [13, 19]. FORA's edge never refuses Googlebot, Bingbot or Applebot [11].",
		),
	},
	{
		q: "Will a signature rule refuse agents I want?",
		a: h(
			"It can. Google signs only some Google-Agent requests and tells sites to fall back to the older checks [13]. On Arkose's network, most legitimate agent sessions carried no verified signature [26].",
		),
	},
	{
		q: "Does Web Bot Auth track my readers?",
		a: h(
			"No. It identifies agents, and a person reading your site signs nothing. One identifier links an agent's requests across sites, so the draft calls it unsuited to an identifier tied to one person [1].",
		),
	},
	{
		q: "Does an agent have to register with each verifier?",
		a: h(
			"Not by the draft, which asks for no prior relationship [1]. Cloudflare counts signatures from bots that registered their key directory through its bot submission form [12]. DataDome asks operators to apply through a form [29]. AWS WAF checks the signature against the agent's key directory and labels the result [27]. A FORA Exchange checks a signature from any key directory that meets FORA's rules, and an account takes one signed request [5, 9].",
		),
	},
];

// The SourceList, numbered as the copy numbers it: an entry's position,
// counted across the groups, is the N in a [N] marker. Generated from the
// page copy's source list.
export const MORE = [
	{ href: ID, text: "How AI agents prove who they are, and what they may do" },
	{ href: "/resources/standards-map/", text: "The standards map" },
	{ href: "/resources/ai-crawlers/", text: "How to control which bots get in" },
	{ href: "/resources/content-marketplaces/", text: "Content marketplaces and FORA" },
];
