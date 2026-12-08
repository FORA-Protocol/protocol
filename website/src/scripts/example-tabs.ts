// The audience switch in "If you can write it in a contract" on the home page: one tab per
// example, and only the chosen example's text is shown.
for (const root of document.querySelectorAll("[data-examples]")) {
	root.classList.add("js");
	const tabs = [...root.querySelectorAll("[data-example-tab]")];
	const show = (id: string | null) => {
		for (const el of root.querySelectorAll<HTMLElement>("[data-example]"))
			el.hidden = el.getAttribute("data-example") !== id;
		for (const tab of tabs) tab.setAttribute("aria-pressed", String(tab.getAttribute("data-example-tab") === id));
	};
	for (const tab of tabs) tab.addEventListener("click", () => show(tab.getAttribute("data-example-tab")));
	show(tabs[0]?.getAttribute("data-example-tab") ?? null);
}
