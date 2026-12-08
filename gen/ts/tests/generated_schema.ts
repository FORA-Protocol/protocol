// What a test needs to look up a generated Zod schema by message name.
import * as schemas from "../wire/schemas.ts";

/** The part of a generated schema the parity tests drive. */
export type GeneratedSchema = { safeParse: (v: unknown) => { success: boolean } };

/** The generated Zod schema of `message`; a message with none fails the test that asks. */
export function generatedSchema(message: string): GeneratedSchema {
	const schema = (schemas as Record<string, GeneratedSchema | undefined>)[`${message}Schema`];
	if (schema === undefined) throw new Error(`no generated schema ${message}Schema`);
	return schema;
}
