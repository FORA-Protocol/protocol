// Typed lookups for the scripts the pages bundle. `document.getElementById` and
// `querySelector` answer a bare `HTMLElement | null` or `Element | null`; these check the
// element is of the class the script uses it as, so no script casts or asserts.

/** A class an element can be checked against, such as `HTMLInputElement`. */
type ElementClass<T extends Element> = abstract new () => T;

/** The element with `id`, when it exists and is an instance of `type`; otherwise null. */
export function findById<T extends Element>(id: string, type: ElementClass<T>): T | null {
	const element = document.getElementById(id);
	return element instanceof type ? element : null;
}

/** The element with `id`, which the page is known to hold; throws when it is missing or of another class. */
export function byId<T extends Element>(id: string, type: ElementClass<T>): T {
	const element = findById(id, type);
	if (element === null) throw new Error(`#${id} is not a ${type.name} on this page`);
	return element;
}

/** The first element inside `root` matching `selector`, when it is an instance of `type`; otherwise null. */
export function find<T extends Element>(root: ParentNode, selector: string, type: ElementClass<T>): T | null {
	const element = root.querySelector(selector);
	return element instanceof type ? element : null;
}

/** Like `find`, for an element the page is known to hold: throws when it is missing. */
export function query<T extends Element>(root: ParentNode, selector: string, type: ElementClass<T>): T {
	const element = find(root, selector, type);
	if (element === null) throw new Error(`${selector} is not a ${type.name} on this page`);
	return element;
}
