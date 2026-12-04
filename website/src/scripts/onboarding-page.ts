// The publisher onboarding page: reads the page URL and the terms controls, asks the
// preview service what an agent would get, and hands the answer to onboarding-render.
import { FORA_ONBOARDING_API_BASE } from "astro:env/client";
import { byId, query } from "../lib/dom";
import { previewDetails } from "../lib/onboarding/default-preview.mjs";
import { fetchPreview } from "../lib/onboarding/preview-client.mjs";
import { buildPagePreviewRequest, previewPageUrl, withPreviewPageUrl } from "../lib/onboarding/request.mjs";
import { OFFERED_USES, partitionUses } from "../lib/onboarding/terms-vocab.mjs";
import { renderAll, renderFailure, setFieldError } from "./onboarding-render";
import { type Failure, type Preview, state } from "./onboarding-state";

type PreviewResult = { aborted: true } | { error: Failure } | { preview: Preview };

// ---- the preview API -----------------------------------------------------
// The single seam where the preview service is called. It answers with its
// own shape; this maps it onto what the page renders.
async function previewOnboarding(body: { article_url: string; domain: string }): Promise<PreviewResult> {
	const controller = new AbortController();
	state.inFlight = controller;

	const outcome = await fetchPreview({
		fetchImpl: (url, init) => window.fetch(url, { ...init, signal: init.signal ?? null }),
		baseUrl: FORA_ONBOARDING_API_BASE,
		body,
		signal: controller.signal,
	});
	// Only the call that still owns the slot clears it. An older call settling
	// late would otherwise wipe a newer one's controller, after which the next
	// request has nothing to cancel and the two run side by side.
	if (state.inFlight !== controller) return { aborted: true };
	state.inFlight = null;

	if ("aborted" in outcome) return { aborted: true };
	if (!outcome.ok) return { error: outcome.failure };

	return { preview: previewDetails(outcome.data, body.article_url, new Date().toISOString(), body.domain) };
}

// ---- terms from the controls --------------------------------------------
// The offer is built by the Exchange, so the controls travel with the request
// rather than being applied to a record here.
function controlState() {
	if (!state.termsTouched) return null;
	const { functions } = partitionUses((token) => byId(`u-${token}`, HTMLInputElement).checked);
	return {
		pricingModel: query(document, 'input[name="model"]:checked', HTMLInputElement).value,
		rate: byId("price", HTMLInputElement).value,
		offeredFunctions: OFFERED_USES,
		permittedFunctions: functions,
		attributionRequired: byId("attr", HTMLInputElement).checked,
	};
}

// ---- wiring --------------------------------------------------------------
function setBusy(busy: boolean): void {
	const button = byId("go", HTMLButtonElement);
	button.disabled = busy;
	button.textContent = busy ? "Reading your page…" : "Show me";
	byId("preview-form", HTMLElement).setAttribute("aria-busy", String(busy));
}

function focusResult(): void {
	const heading = byId("preview-heading", HTMLElement);
	heading.focus({ preventScroll: true });
	heading.scrollIntoView({
		behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth",
		block: "start",
	});
}

// Changing a control costs a round trip, because the Exchange builds the
// offer. Debounce so a burst of clicks is one request, and leave the previous
// offer on screen, dimmed, rather than blanking it.
const TERMS_DEBOUNCE_MS = 400;
let termsTimer = 0;

// Explicit submissions, shared links and controls use the same request path.
async function runPreview({ explicit = false, keepTerms = false } = {}): Promise<void> {
	window.clearTimeout(termsTimer);
	const requestId = ++state.requestId;
	state.inFlight?.abort();
	state.inFlight = null;
	setFieldError("url", "");
	setFieldError("price", "");
	byId("failure", HTMLElement).hidden = true;
	const url = byId("url", HTMLInputElement);
	const built = buildPagePreviewRequest({
		url: keepTerms ? state.url : url.value,
		controls: keepTerms ? controlState() : null,
	});
	if (!built.ok) {
		setBusy(false);
		byId("offer", HTMLElement).setAttribute("aria-busy", "false");
		renderFailure({ field: built.field, headline: built.message }, { moveFocus: explicit });
		return;
	}
	if (!keepTerms) {
		url.value = built.body.article_url;
		// A submitted page starts with its own detected terms or demo defaults.
		state.termsTouched = false;
		history.replaceState(history.state, "", withPreviewPageUrl(window.location.href, built.body.article_url));
		byId("result", HTMLElement).hidden = true;
	}
	setBusy(true);
	byId("status", HTMLElement).textContent = "Reading your page.";

	const result = await previewOnboarding(built.body);
	if (requestId !== state.requestId) return;

	setBusy(false);
	byId("offer", HTMLElement).setAttribute("aria-busy", "false");

	if ("aborted" in result) return;
	if ("error" in result) {
		renderFailure(result.error, { moveFocus: explicit });
		return;
	}

	state.domain = result.preview.domain;
	state.url = built.body.article_url;
	state.preview = result.preview;
	renderAll(result.preview);
	if (explicit) focusResult();
}

function scheduleTermsRefresh(): void {
	if (!state.url || byId("result", HTMLElement).hidden) return;
	// Once the visitor edits a control the terms are theirs, and the line above
	// the offer must stop crediting the site's own file for them.
	if (!state.termsTouched) {
		byId("terms-source", HTMLElement).textContent =
			"Your preview controls override the terms shown here. Your site is unchanged.";
	}
	state.termsTouched = true;
	window.clearTimeout(termsTimer);
	state.inFlight?.abort();
	state.inFlight = null;
	++state.requestId;
	byId("offer", HTMLElement).setAttribute("aria-busy", "true");
	termsTimer = window.setTimeout(() => void runPreview({ keepTerms: true }), TERMS_DEBOUNCE_MS);
}

byId("preview-form", HTMLElement).addEventListener("submit", (event) => {
	event.preventDefault();
	void runPreview({ explicit: true });
});

for (const radio of document.querySelectorAll('input[name="model"]')) {
	radio.addEventListener("change", () => {
		byId("price", HTMLInputElement).disabled =
			query(document, 'input[name="model"]:checked', HTMLInputElement).value === "free";
		setFieldError("price", "");
		scheduleTermsRefresh();
	});
}
byId("price", HTMLInputElement).addEventListener("input", () => {
	const input = byId("price", HTMLInputElement);
	const capped = input.value.replace(/(\.\d{6})\d+/, "$1");
	if (input.value !== capped) input.value = capped;
	scheduleTermsRefresh();
});
for (const id of ["attr", ...OFFERED_USES.map((token) => `u-${token}`)]) {
	byId(id, HTMLElement).addEventListener("input", scheduleTermsRefresh);
}
byId("url", HTMLInputElement).addEventListener("input", () => setFieldError("url", ""));

const sharedUrl = previewPageUrl(window.location.href);
if (sharedUrl !== null) {
	byId("url", HTMLInputElement).value = sharedUrl;
	void runPreview();
}
