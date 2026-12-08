// The `astro:env/client` module as astro.config.mjs declares it in `env.schema`.
// `astro sync` writes the same declaration to .astro/env.d.ts, which tsconfig.json
// excludes so the type gate reads the same files on a fresh checkout as after a build;
// without this file the gate would see the module with no members. Keep the names in
// step with the schema's client variables.
declare module "astro:env/client" {
	export const FORA_ONBOARDING_API_BASE: string;
	export const FORA_PUBLISHER_CONSOLE_URL: string;
	export const FORA_PUBLISHER_CONTACT_URL: string;
}

// A TypeScript module that imports an .astro component, such as
// components/landing/vendor-blocks.ts, needs its type; tsc does not read .astro files,
// and the Astro language server resolves them for the files it checks itself.
declare module "*.astro" {
	import type { AstroComponentFactory } from "astro/runtime/server/index.js";
	const component: AstroComponentFactory;
	export default component;
}
