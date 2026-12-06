// The ports this SDK names, in one place: the range a TCP port has and the two defaults a URL
// scheme leaves implicit. Not an entry point of the package.

/** The lowest port a TCP port can be. */
export const MIN_PORT = 1;

/** The highest port a TCP port can be. */
export const MAX_PORT = 65535;

/** The port http reaches when a URL names none. */
export const HTTP_DEFAULT_PORT = 80;

/** The port https reaches when a URL names none. */
export const HTTPS_DEFAULT_PORT = 443;
