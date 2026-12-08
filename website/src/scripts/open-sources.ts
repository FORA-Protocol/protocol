// The sources of a resource page sit in a closed <details id="all-sources">. A citation
// marker, or any link to #src-N, opens it before the browser scrolls to the entry.
import { findById } from "../lib/dom";

const box = findById("all-sources", HTMLDetailsElement);

if (box) {
	const openForHash = () => {
		if (/^#src-\d+$/.test(location.hash) && !box.open) {
			box.open = true;
			document.getElementById(location.hash.slice(1))?.scrollIntoView();
		}
	};
	window.addEventListener("hashchange", openForHash);
	// A second click on the same marker fires no hashchange.
	document.addEventListener("click", (e) => {
		if (e.target instanceof Element && e.target.closest('a[href^="#src-"]')) box.open = true;
	});
	openForHash();
}
