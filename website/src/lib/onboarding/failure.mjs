// Turning a failed preview call into something a visitor can act on.
//
// Every status and error kind the service can produce is mapped here, in one
// table, so the wording is tested rather than scattered through the page.
// Pure: it takes a status and a parsed body, and returns plain data.

/**
 * @typedef {object} FailureInput
 * @property {number} [status]
 * @property {any} [body] The parsed response body, when there was one.
 * @property {unknown} [networkError]
 */

/**
 * One row of the failure table. A call matches the first row whose `statuses` hold its
 * HTTP status or whose `kinds` hold the `kind` the service named in the body. A row
 * with `serviceMessage` shows the service's own message when it sent one.
 * @typedef {object} FailureRow
 * @property {number[]} statuses
 * @property {string[]} kinds
 * @property {string} kind
 * @property {string} headline
 * @property {string} detail
 * @property {boolean} [serviceMessage]
 */

/** @type {FailureRow[]} */
const FAILURES = [
	{
		statuses: [429],
		kinds: [],
		kind: "rate_limited",
		headline: "Too many previews from your network",
		detail: "Wait about a minute, then try again.",
	},
	{
		statuses: [413],
		kinds: [],
		kind: "too_large",
		headline: "That request was too long",
		detail: "Try a shorter article address.",
	},
	{
		statuses: [400],
		kinds: ["invalid_request"],
		kind: "invalid_request",
		headline: "We could not read that request",
		detail: "Check the domain and try again.",
		serviceMessage: true,
	},
	{
		statuses: [422],
		kinds: ["terms_rejected"],
		kind: "terms_rejected",
		headline: "The Exchange would refuse those terms",
		detail: "Adjust the terms below and the sample will update.",
		serviceMessage: true,
	},
	{
		statuses: [502],
		kinds: ["upstream"],
		kind: "upstream",
		headline: "We couldn’t read this page.",
		detail: "Try again or use another page.",
	},
	{
		statuses: [504],
		kinds: ["timeout"],
		kind: "timeout",
		headline: "We couldn’t read this page.",
		detail: "Try again or use another page.",
	},
];

/**
 * Describe a failed call.
 *
 * `networkError` is set when fetch itself rejected, which on this page most
 * often means the browser refused the cross-origin call rather than that the
 * service is down. Returns:
 *   { kind, headline, detail, violations }
 * where each violation is { message, path }.
 * @param {FailureInput} [input]
 */
export function describeFailure({ status, body, networkError } = {}) {
	if (networkError) {
		return {
			kind: "network",
			headline: "We could not reach the preview service",
			detail: "The check did not get through. Check your connection and try again.",
			violations: [],
		};
	}

	const kind = typeof body?.kind === "string" && body.kind !== "" ? body.kind : null;
	const serviceMessage = typeof body?.error === "string" && body.error !== "" ? body.error : "";
	const violations = describeViolations(body?.violations);

	const row = FAILURES.find(
		(r) => (status !== undefined && r.statuses.includes(status)) || (kind !== null && r.kinds.includes(kind)),
	);
	if (row) {
		const detail = row.serviceMessage ? serviceMessage || row.detail : row.detail;
		return { kind: row.kind, headline: row.headline, detail, violations };
	}

	return {
		kind: "internal",
		headline: "Something went wrong on our side",
		detail: serviceMessage || "Try again in a moment.",
		violations,
	};
}

/** @param {unknown} raw */
function describeViolations(raw) {
	if (!Array.isArray(raw)) return [];
	return raw
		.filter((entry) => entry && typeof entry === "object")
		.map((entry) => ({
			message: String(entry.message ?? "").trim(),
			path: String(entry.path ?? "").trim(),
		}))
		.filter((entry) => entry.message !== "");
}
