// The classes of an HTTP status the SDK tells apart. Not an entry point of the package.

/** Whether `status` is a 3xx, whichever of them a caller follows. */
export function isRedirectClass(status: number): boolean {
	return status >= 300 && status < 400;
}

/** Whether `status` is a 2xx. */
export function isSuccessClass(status: number): boolean {
	return status >= 200 && status < 300;
}
