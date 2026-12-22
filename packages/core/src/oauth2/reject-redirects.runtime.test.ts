import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import { refreshAccessToken } from "./refresh-access-token";
import { fetchRefusingRedirects } from "./reject-redirects";

/**
 * Exercises the real `betterFetch` (only `globalThis.fetch` is mocked) to prove
 * the control end to end: a redirecting token endpoint is rejected and the
 * redirect is never followed to the internal host.
 */
describe("server-side OAuth fetch refuses redirects via real betterFetch", () => {
	const originalFetch = globalThis.fetch;
	const mockedFetch = vi.fn() as unknown as typeof fetch &
		ReturnType<typeof vi.fn>;

	beforeEach(() => {
		mockedFetch.mockReset();
		globalThis.fetch = mockedFetch;
	});

	afterAll(() => {
		globalThis.fetch = originalFetch;
	});

	it("rejects a 302 from the token endpoint and never follows it", async () => {
		mockedFetch.mockResolvedValueOnce(
			new Response("", {
				status: 302,
				headers: { location: "http://169.254.169.254/" },
			}),
		);

		await expect(
			refreshAccessToken({
				refreshToken: "refresh-token",
				options: { clientId: "client", clientSecret: "secret" },
				tokenEndpoint: "https://idp.example/token",
			}),
		).rejects.toThrow(/refuse redirects to prevent SSRF/);

		expect(mockedFetch).toHaveBeenCalledTimes(1);
		const init = mockedFetch.mock.calls[0]?.[1] as RequestInit | undefined;
		expect(init?.redirect).toBe("manual");
	});

	it("preserves caller onError handlers for non-redirect errors", async () => {
		const onError = vi.fn();
		mockedFetch.mockResolvedValueOnce(
			new Response(JSON.stringify({ error: "invalid_client" }), {
				status: 401,
				headers: { "content-type": "application/json" },
			}),
		);

		const result = await fetchRefusingRedirects("https://idp.example/token", {
			onError,
		});

		expect(result.error).toBeDefined();
		expect(onError).toHaveBeenCalledTimes(1);
		expect(onError.mock.calls[0]?.[0].response.status).toBe(401);
	});

	it("throws the redirect-specific error when betterFetch throw mode is enabled", async () => {
		mockedFetch.mockResolvedValueOnce(
			new Response("", {
				status: 302,
				headers: { location: "http://169.254.169.254/" },
			}),
		);

		await expect(
			fetchRefusingRedirects("https://idp.example/token", { throw: true }),
		).rejects.toThrow(/refuse redirects to prevent SSRF/);
	});

	it("follows a same-host redirect from the token endpoint and sends the trace cookie", async () => {
		mockedFetch
			.mockResolvedValueOnce(
				new Response("", {
					status: 307,
					headers: [
						["location", "/token-final"],
						["set-cookie", "trace=abc; Path=/"],
					],
				}),
			)
			.mockResolvedValueOnce(
				new Response(
					JSON.stringify({
						access_token: "refreshed-token",
						token_type: "Bearer",
					}),
					{
						status: 200,
						headers: { "content-type": "application/json" },
					},
				),
			);

		const tokens = await refreshAccessToken({
			refreshToken: "refresh-token",
			options: { clientId: "client", clientSecret: "secret" },
			tokenEndpoint: "https://idp.example/token",
		});

		expect(tokens.accessToken).toBe("refreshed-token");
		expect(mockedFetch).toHaveBeenCalledTimes(2);
		expect(String(mockedFetch.mock.calls[1]?.[0])).toBe(
			"https://idp.example/token-final",
		);
		const init = mockedFetch.mock.calls[1]?.[1] as RequestInit;
		expect(init.method).toBe("POST");
		expect(new Headers(init.headers).get("cookie")).toContain("trace=abc");
	});
});
