// Renders the publisher onboarding page's result and failure sections from the state.
// Every value shown came from the preview service, which read it off a site the visitor
// named: it goes in as a text node, or through `escapeHtml`, never as raw markup.
import { FORA_PUBLISHER_CONTACT_URL } from "astro:env/client";
import { byId, findById, query } from "../lib/dom";
import { CONTACT_LABEL, cdnPresentation } from "../lib/onboarding/cdn-integrations.mjs";
import { unreadableNote } from "../lib/onboarding/default-preview.mjs";
import { offerOutline, resolvedControls } from "../lib/onboarding/offer-outline.mjs";
import { escapeHtml as esc, highlightJson } from "../lib/onboarding/record.mjs";
import { OFFERED_USES } from "../lib/onboarding/terms-vocab.mjs";
import { type Failure, type Preview, state } from "./onboarding-state";

type OutlineNode = ReturnType<typeof offerOutline>["nodes"][number];

/** Show `message` under the control `fieldId`, or clear it when there is none. */
export function setFieldError(fieldId: string, message?: string): void {
	const input = findById(fieldId, HTMLElement);
	const slot = findById(`${fieldId}-error`, HTMLElement);
	if (slot) slot.textContent = message ?? "";
	if (input) {
		if (message) input.setAttribute("aria-invalid", "true");
		else input.removeAttribute("aria-invalid");
	}
}

// A site that publishes an RSL license has already stated its terms, so the
// controls open on those rather than on a default nobody chose. Only until
// the visitor changes one: from then on the controls are theirs and a
// rebuilt offer must not move them.
function syncControls(preview: Preview): void {
	const controls = resolvedControls(preview.offer, OFFERED_USES);
	if (!controls || !preview.hasOffer) return;

	byId(controls.pricingModel === "free" ? "m-free" : "m-paid", HTMLInputElement).checked = true;
	const price = byId("price", HTMLInputElement);
	price.disabled = controls.pricingModel === "free";
	if (controls.rate) price.value = controls.rate;
	for (const token of OFFERED_USES) {
		byId(`u-${token}`, HTMLInputElement).checked = controls.permittedFunctions.includes(token);
	}
	byId("attr", HTMLInputElement).checked = controls.attributionRequired;
}

// Built as nodes, never as markup.
function outlineList(nodes: OutlineNode[]): HTMLUListElement {
	const list = document.createElement("ul");
	for (const node of nodes) {
		const item = document.createElement("li");
		if (node.label) {
			const label = document.createElement("span");
			label.className = "lbl";
			label.textContent = node.label;
			item.append(label);
		}
		if (node.value !== undefined) {
			const value = document.createElement("span");
			value.className = "val";
			value.textContent = ` ${node.value}`;
			item.append(value);
		}
		if (node.children) item.append(outlineList(node.children));
		list.append(item);
	}
	return list;
}

function renderOffer(preview: Preview): void {
	const host = byId("offer", HTMLElement);
	host.hidden = false;
	host.textContent = "";

	const { hasOffer, unreadable, titlePlaceholder, cdn } = preview;
	byId("sample", HTMLElement).hidden = !hasOffer;
	byId("offer-unavailable", HTMLElement).hidden = hasOffer;
	byId("content-status", HTMLElement).hidden = !hasOffer;
	byId("offer-unavailable-detail", HTMLElement).textContent = unreadable
		? unreadableNote(unreadable, cdn)
		: preview.contentRead
			? "Page content was read successfully, but no agent package was returned."
			: "We couldn’t read this page. Try again or use another page.";
	// The offer is built from the terms, not the page text, so a page that
	// was blocked or had no title still gets one, with a placeholder title.
	const placeholder = byId("offer-placeholder", HTMLElement);
	placeholder.hidden = !(hasOffer && titlePlaceholder);
	placeholder.textContent =
		hasOffer && titlePlaceholder
			? `${unreadable ? unreadableNote(unreadable, cdn) : "Your site gave no title for this page."} The offer title below is a placeholder; everything else in the offer is real.`
			: "";
	if (hasOffer) host.append(outlineList(offerOutline(preview.offer).nodes));
}

// The page's one way to link to the publisher contact address. Built from
// nodes, so neither the configured address nor the label is parsed as markup.
// The class goes on before the href, and only when given, so the markup reads
// exactly as it would have been written by hand.
function contactLink(label: string, className?: string): HTMLAnchorElement {
	const link = document.createElement("a");
	if (className) link.className = className;
	link.href = FORA_PUBLISHER_CONTACT_URL;
	link.textContent = label;
	return link;
}

function renderManifest(preview: Preview): void {
	const manifest = byId("manifest", HTMLElement);
	if (!preview.manifest) {
		manifest.replaceChildren(
			"We could not generate your discovery file for this domain. ",
			contactLink(CONTACT_LABEL),
			" and we will send it.",
		);
		return;
	}
	manifest.innerHTML =
		`<span class="c"># https://${esc(state.domain)}/.well-known/fora.json  (configuration preview)</span>\n` +
		highlightJson(JSON.stringify(preview.manifest, null, 2));
}

function renderCdn(preview: Preview): void {
	const cdn = cdnPresentation(preview.cdn);
	let html =
		`<span class="pill ${esc(cdn.tone)}">${esc(cdn.badge)}</span>` +
		`<h3>${esc(cdn.title)}</h3><p>${esc(cdn.description)}</p>` +
		(cdn.guidance ? `<p class="note">${esc(cdn.guidance)}</p>` : "") +
		(cdn.contact ? '<p class="cdn-contact"></p>' : "");

	if (preview.evidence.length) {
		html +=
			`<div class="evidence"><p>How we detected your CDN? ${esc(cdn.evidenceIntro)}</p><dl>` +
			preview.evidence.map(([k, v]: [string, string]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("") +
			"</dl></div>";
	}
	const card = byId("cdn-card", HTMLElement);
	card.innerHTML = html;
	if (cdn.contact) query(card, ".cdn-contact", HTMLElement).append(contactLink(cdn.contact, "btn btn-ghost"));
}

/** Render a preview the service produced, and say so to assistive technology. */
export function renderAll(preview: Preview): void {
	byId("failure", HTMLElement).hidden = true;
	const source = byId("preview-source", HTMLAnchorElement);
	source.textContent = preview.sourceUrl;
	source.setAttribute("href", preview.sourceUrl);
	const checked = byId("preview-checked", HTMLTimeElement);
	checked.dateTime = preview.checkedAt;
	checked.textContent = new Date(preview.checkedAt).toLocaleString();
	byId("terms-source", HTMLElement).textContent =
		preview.termsNote +
		(preview.termsSource === "detected" && preview.termsDocument ? ` Source: ${preview.termsDocument}` : "");

	const warnings = byId("r-warnings", HTMLElement);
	warnings.textContent = "";
	for (const warning of preview.contentRead ? preview.warnings : []) {
		const item = document.createElement("li");
		item.textContent = warning;
		warnings.append(item);
	}
	renderCdn(preview);
	renderManifest(preview);
	if (!state.termsTouched) syncControls(preview);
	renderOffer(preview);
	byId("result", HTMLElement).hidden = false;
	byId("status", HTMLElement).textContent = `Preview ready for ${state.domain}.`;
}

function violationList(violations: NonNullable<Failure["violations"]>): string {
	const rows = violations.map((v) => `<dt>${esc(v.path || "terms")}</dt><dd>${esc(v.message)}</dd>`).join("");
	return `<div class="evidence"><div class="k">What the Exchange said</div><dl>${rows}</dl></div>`;
}

/** Show a failure under its control when it has one, otherwise in the failure card. */
export function renderFailure(failure: Failure, { moveFocus = false } = {}): void {
	const status = byId("status", HTMLElement);
	if (failure.field) {
		const field = failure.field === "rate" ? "price" : failure.field;
		setFieldError(field, failure.headline);
		if (field === "price") byId("offer", HTMLElement).hidden = true;
		status.textContent = failure.headline;
		if (moveFocus) findById(field, HTMLElement)?.focus();
		return;
	}
	byId("result", HTMLElement).hidden = true;
	const card = byId("failure-card", HTMLElement);
	card.innerHTML =
		`<h3>${esc(failure.headline)}</h3>` +
		(failure.detail ? `<p>${esc(failure.detail)}</p>` : "") +
		(failure.violations?.length ? violationList(failure.violations) : "");
	byId("failure", HTMLElement).hidden = false;
	if (moveFocus) card.focus();
	status.textContent = `${failure.headline} ${failure.detail ?? ""}`;
}
