// The network diagram on the home page: lines between the diagram's nodes (agents, the
// hub, Exchanges and catalogs), drawn on a canvas from the nodes' real positions and
// redrawn when the page loads, resizes or finishes loading its fonts.
import { findById } from "../lib/dom";

interface Anchor {
	l: number;
	r: number;
	y: number;
}

function drawNet() {
	const box = findById("netDiagram", HTMLElement);
	const canvas = findById("netCanvas", HTMLCanvasElement);
	const ctx = canvas?.getContext("2d");
	if (!box || !canvas || !ctx) return;
	const dpr = window.devicePixelRatio || 1;
	canvas.width = box.offsetWidth * dpr;
	canvas.height = box.offsetHeight * dpr;
	ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
	ctx.clearRect(0, 0, box.offsetWidth, box.offsetHeight);
	const r0 = box.getBoundingClientRect();
	const at = (el: Element): Anchor => {
		const r = el.getBoundingClientRect();
		return { l: r.left - r0.left - 3, r: r.right - r0.left + 3, y: r.top - r0.top + r.height / 2 };
	};
	const line = (a: Anchor, b: Anchor) => {
		ctx.beginPath();
		ctx.moveTo(a.r, a.y);
		ctx.lineTo(b.l, b.y);
		ctx.stroke();
	};
	const q = (k: string) => [...box.querySelectorAll(`[data-net="${k}"]`)].map(at);
	const hub = q("hub")[0];
	if (!hub) return;
	const exs = q("ex");
	const cats = q("cat");
	ctx.strokeStyle = "#4f6df5";
	ctx.lineWidth = 1.5;
	ctx.globalAlpha = 0.55;
	for (const agent of q("agent")) line(agent, hub);
	for (const ex of exs) line(hub, ex);
	ctx.globalAlpha = 0.22;
	ctx.lineWidth = 1;
	for (const ex of exs) for (const cat of cats) line(ex, cat);
	ctx.globalAlpha = 1;
}

window.addEventListener("load", drawNet);
window.addEventListener("resize", drawNet);
void document.fonts?.ready.then(drawNet);
