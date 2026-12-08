// The scenario explorer on /protocol/: two tabs (an article, a track), the steps of the
// chosen scenario as a list, and the payload of the chosen step beside it. The scenarios
// are in src/data/protocol-scenarios.ts.
import { SCENARIOS, type Scenario } from "../data/protocol-scenarios";
import { byId } from "../lib/dom";
import { required } from "../lib/required";

const detail = byId("archDetailInner", HTMLElement);
const stepsList = byId("archStepsList", HTMLElement);
const story = byId("archStory", HTMLElement);
const tabs = SCENARIOS.map((_, i) => byId(`archTab${i}`, HTMLButtonElement));
let current = 0;

const party = (name: string, isExchange: boolean) =>
	`<span class="arch-party${isExchange ? " exchange" : ""}">${name}</span>`;
const ARROW = '<span class="arch-step-arrow" aria-hidden="true">→</span>';

const scenario = (): Scenario => required(SCENARIOS[current], `scenario ${current}`);

function renderSteps() {
	stepsList.innerHTML = scenario()
		.steps.map(
			(step, i) => `
        <button type="button" class="arch-step-row" aria-controls="archDetail" data-step="${i}">
          <span class="arch-step-num">${i + 1}</span>
          <span class="arch-step-parties">${party(step.from, step.exFrom)}${ARROW}${party(step.to, step.exTo)}</span>
          <span class="arch-step-desc"><span class="arch-phase">${step.phase}</span> ${step.desc}</span>
        </button>`,
		)
		.join("");
}

function showStep(index: number) {
	const step = required(scenario().steps[index], `step ${index} of scenario ${current}`);
	for (const [i, row] of stepsList.querySelectorAll("button").entries()) {
		row.classList.toggle("active", i === index);
		row.setAttribute("aria-pressed", String(i === index));
	}
	detail.innerHTML = `
        <span class="payload-label"><span class="arch-phase">${step.phase}</span> Step ${index + 1}: ${step.from} → ${step.to}</span>
        <div class="arch-transfer" aria-hidden="true">${party(step.from, step.exFrom)}<span class="transfer-line"></span>${party(step.to, step.exTo)}</div>
        <p class="payload-desc">${step.desc}</p>
        <pre class="payload-code">${step.json}</pre>
        <a class="payload-link" href="${step.link}">${step.linkText}</a>`;
}

function showScenario(index: number) {
	current = index;
	for (const [i, tab] of tabs.entries()) {
		tab.classList.toggle("active", i === index);
		tab.setAttribute("aria-pressed", String(i === index));
	}
	story.innerHTML = scenario().story;
	renderSteps();
	showStep(0);
}

for (const [i, tab] of tabs.entries()) tab.addEventListener("click", () => showScenario(i));
stepsList.addEventListener("click", (e) => {
	const row = e.target instanceof Element ? e.target.closest("button[data-step]") : null;
	if (row instanceof HTMLButtonElement) showStep(Number(row.getAttribute("data-step")));
});

showScenario(0);
