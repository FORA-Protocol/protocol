// How the TypeScript suites call the resolver faces through the Node entry.
//
// HOST_FACES is the one table of the faces that read a host another party named, by the
// name the Go corpora give them (resolver-default-vectors.json and
// deprecated-option-vectors.json). Each entry calls the face with the host and the options
// a row sets: an injected transport, the deprecated scheme or port, an allow overlay. A
// row that sets none calls the face as a caller injecting nothing does.

import type { FetchLike } from "../resolvers/fetch.ts";
import {
	createWBAOfferDirectoryFetch,
	createWellKnownEndpointResolver,
	createWellKnownRequirementsReader,
	readManifest,
	readWBADirectory,
} from "../resolvers/index.ts";

/** The options a row may set on a host face. Each face reads the ones it takes. */
export interface FaceOptions {
	fetch?: FetchLike;
	scheme?: string;
	port?: string;
	allow?: (host: string) => boolean;
}

/** Each host face, called for `host` with the options a row sets. */
export const HOST_FACES: Readonly<Record<string, (host: string, opts: FaceOptions) => Promise<unknown>>> = {
	manifest_reader: (host, opts) => readManifest(host, opts),
	wba_directory_reader: (host, opts) => readWBADirectory(host, opts),
	wellknown_endpoint_resolver: (host, opts) => createWellKnownEndpointResolver(opts).resolveEndpoint(host),
	registration_requirements_reader: (host, opts) =>
		createWellKnownRequirementsReader(opts).resolveRegistrationRequirements(host),
	offer_directory_fetch: (host, opts) => createWBAOfferDirectoryFetch(opts)(host),
};
