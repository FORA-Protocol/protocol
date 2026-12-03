// withLoopback sets the SSRF flags only while its callback runs.
import { describe, expect, it, vi } from "vitest";
import { isolateSsrfEnv, withLoopback } from "./harness/ssrf-env.ts";

isolateSsrfEnv();

describe("withLoopback", () => {
	it("sets both flags during the callback and unsets them when it returns", async () => {
		const during = await withLoopback(async () => [process.env.SKIP_SSRF, process.env.ALLOW_INSECURE]);
		expect(during).toEqual(["true", "true"]);
		expect(process.env.SKIP_SSRF).toBe("");
		expect(process.env.ALLOW_INSECURE).toBe("");
	});

	it("unsets the flags when the callback throws", async () => {
		await expect(
			withLoopback(async () => {
				throw new Error("boom");
			}),
		).rejects.toThrow("boom");
		expect(process.env.SKIP_SSRF).toBe("");
		expect(process.env.ALLOW_INSECURE).toBe("");
	});

	it("sets only the flags it is given", async () => {
		const during = await withLoopback(
			async () => [process.env.SKIP_SSRF, process.env.ALLOW_INSECURE],
			["ALLOW_INSECURE"],
		);
		expect(during).toEqual(["", "true"]);
		expect(process.env.ALLOW_INSECURE).toBe("");
	});

	it("gives a flag that was already set its previous value back", async () => {
		vi.stubEnv("ALLOW_INSECURE", "1");
		await withLoopback(async () => undefined);
		expect(process.env.ALLOW_INSECURE).toBe("1");
		expect(process.env.SKIP_SSRF).toBe("");
	});
});
