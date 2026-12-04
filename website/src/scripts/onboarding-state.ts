// The state the publisher onboarding page's scripts share: what the visitor asked for,
// what the preview service answered, and the one request that may still be running.
import type { previewDetails } from "../lib/onboarding/default-preview.mjs";

/** What the page shows about one previewed page. */
export type Preview = ReturnType<typeof previewDetails>;

/** A failure, as `describeFailure` words it for the visitor. */
export interface Failure {
	headline: string;
	detail?: string | undefined;
	/** The control the failure belongs to, when it belongs to one. */
	field?: string | undefined;
	violations?: { path?: string | undefined; message: string }[] | undefined;
}

export interface PageState {
	domain: string;
	url: string;
	preview: Preview | null;
	inFlight: AbortController | null;
	requestId: number;
	/**
	 * Whether the visitor has touched a terms control. Until then no terms are sent and
	 * the service resolves them from the site's own RSL license.
	 */
	termsTouched: boolean;
}

export const state: PageState = {
	domain: "",
	url: "",
	preview: null,
	inFlight: null,
	requestId: 0,
	termsTouched: false,
};
