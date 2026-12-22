import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
	fetchRefusingRedirects,
	fetchSameHostRedirects,
} from "./reject-redirects";

/**
 * @see https://fetch.spec.whatwg.org/#concept-filtered-response-opaque-redirect
 */
describe("fetchRefusingRedirects", () => {
	const endpoint = "https://idp.example/token";
	const mockedFetch = vi.fn<typeof fetch>();
	beforeEach(() => {
		mockedFetch.mockReset();
		vi.stubGlobal("fetch", mockedFetch);
	});
	afterEach(() => vi.unstubAllGlobals());

	it.each([301, 302, 303, 307, 308])(
		"refuses HTTP %s without following it",
		async (status) => {
			mockedFetch.mockResolvedValueOnce(
				new Response("", {
					status,
					headers: { location: "http://internal.example" },
				}),
			);

			await expect(fetchRefusingRedirects(endpoint)).rejects.toThrow(
				/refuse redirects/,
			);
			expect(mockedFetch.mock.calls[0]?.[1]?.redirect).toBe("manual");
		},
	);

	it("refuses an opaque redirect response", async () => {
		const response = new Response("", { status: 302 });
		Object.defineProperties(response, {
			type: { value: "opaqueredirect" },
			status: { value: 0 },
		});
		mockedFetch.mockResolvedValueOnce(response);

		await expect(fetchRefusingRedirects(endpoint)).rejects.toThrow(
			/refuse redirects/,
		);
	});

	it.each([200, 304, 400, 401])(
		"preserves HTTP %s responses",
		async (status) => {
			mockedFetch.mockResolvedValueOnce(new Response(null, { status }));

			await expect(fetchRefusingRedirects(endpoint)).resolves.toBeDefined();
		},
	);

	it("preserves redirect refusal when an error callback throws", async () => {
		mockedFetch.mockResolvedValueOnce(new Response("", { status: 302 }));

		await expect(
			fetchRefusingRedirects(endpoint, {
				onError: () => {
					throw new Error("custom callback");
				},
			}),
		).rejects.toThrow(/refuse redirects/);
	});

	it("follows a same-host redirect and sends Set-Cookie values as Cookie", async () => {
		mockedFetch
			.mockResolvedValueOnce(
				new Response("", {
					status: 302,
					headers: [
						["location", "/final-token"],
						["set-cookie", "trace=abc123; Path=/; HttpOnly"],
						["set-cookie", "appliance=waf; Path=/"],
					],
				}),
			)
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ access_token: "token" }), {
					status: 200,
					headers: { "content-type": "application/json" },
				}),
			);

		const result = await fetchRefusingRedirects<{ access_token: string }>(
			endpoint,
		);

		expect(result.data?.access_token).toBe("token");
		expect(mockedFetch).toHaveBeenCalledTimes(2);
		expect(String(mockedFetch.mock.calls[1]?.[0])).toBe(
			"https://idp.example/final-token",
		);
		const secondInit = mockedFetch.mock.calls[1]?.[1] as RequestInit;
		expect(secondInit.redirect).toBe("manual");
		expect(new Headers(secondInit.headers).get("cookie")).toBe(
			"trace=abc123; appliance=waf",
		);
	});

	it("replays the POST body and merges cookies into the caller's Cookie header", async () => {
		mockedFetch
			.mockResolvedValueOnce(
				new Response("", {
					status: 307,
					headers: [
						["location", "/final-token"],
						["set-cookie", "trace=abc123; Path=/"],
					],
				}),
			)
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ access_token: "token" }), {
					status: 200,
					headers: { "content-type": "application/json" },
				}),
			);

		await fetchRefusingRedirects(endpoint, {
			method: "POST",
			headers: {
				"content-type": "application/x-www-form-urlencoded",
				accept: "application/json",
				cookie: "existing=1",
			},
			body: new URLSearchParams({
				grant_type: "authorization_code",
				code: "auth-code",
			}),
		});

		expect(mockedFetch).toHaveBeenCalledTimes(2);
		const secondInit = mockedFetch.mock.calls[1]?.[1] as RequestInit;
		const secondHeaders = new Headers(secondInit.headers);
		expect(secondInit.method).toBe("POST");
		expect(String(secondInit.body)).toBe(
			"grant_type=authorization_code&code=auth-code",
		);
		expect(secondHeaders.get("content-type")).toBe(
			"application/x-www-form-urlencoded",
		);
		expect(secondHeaders.get("cookie")).toBe("existing=1; trace=abc123");
	});

	it("accumulates cookies across multiple same-host hops", async () => {
		mockedFetch
			.mockResolvedValueOnce(
				new Response("", {
					status: 302,
					headers: [
						["location", "/step2"],
						["set-cookie", "trace=one; Path=/"],
					],
				}),
			)
			.mockResolvedValueOnce(
				new Response("", {
					status: 302,
					headers: [
						["location", "/step3"],
						["set-cookie", "stamp=two; Path=/"],
					],
				}),
			)
			.mockResolvedValueOnce(new Response(null, { status: 200 }));

		await fetchRefusingRedirects(endpoint);

		expect(mockedFetch).toHaveBeenCalledTimes(3);
		const thirdInit = mockedFetch.mock.calls[2]?.[1] as RequestInit;
		expect(new Headers(thirdInit.headers).get("cookie")).toBe(
			"trace=one; stamp=two",
		);
	});

	it("does not send a cookie to a path outside its Path attribute", async () => {
		mockedFetch
			.mockResolvedValueOnce(
				new Response("", {
					status: 302,
					headers: [
						["location", "/final-token"],
						["set-cookie", "scoped=1; Path=/api/auth"],
					],
				}),
			)
			.mockResolvedValueOnce(new Response(null, { status: 200 }));

		await fetchRefusingRedirects(endpoint);

		const secondInit = mockedFetch.mock.calls[1]?.[1] as RequestInit;
		expect(new Headers(secondInit.headers).get("cookie")).toBeNull();
	});

	it("refuses a later hop that leaves the host", async () => {
		mockedFetch
			.mockResolvedValueOnce(
				new Response("", {
					status: 307,
					headers: { location: "https://idp.example/step2" },
				}),
			)
			.mockResolvedValueOnce(
				new Response("", {
					status: 302,
					headers: { location: "http://169.254.169.254/latest/meta-data" },
				}),
			);

		await expect(fetchRefusingRedirects(endpoint)).rejects.toThrow(
			/refuse redirects/,
		);
		expect(mockedFetch).toHaveBeenCalledTimes(2);
	});

	it("refuses an HTTPS endpoint redirecting to cleartext HTTP", async () => {
		mockedFetch.mockResolvedValueOnce(
			new Response("", {
				status: 307,
				headers: { location: "http://idp.example/final-token" },
			}),
		);

		await expect(fetchRefusingRedirects(endpoint)).rejects.toThrow(
			/refuse redirects/,
		);
		expect(mockedFetch).toHaveBeenCalledTimes(1);
	});

	it("refuses a redirect without a Location header", async () => {
		mockedFetch.mockResolvedValueOnce(new Response("", { status: 302 }));

		await expect(fetchRefusingRedirects(endpoint)).rejects.toThrow(
			/refuse redirects/,
		);
	});

	it("refuses when a same-host redirect chain exceeds the hop limit", async () => {
		mockedFetch.mockImplementation(
			async () =>
				new Response("", {
					status: 307,
					headers: { location: "https://idp.example/next" },
				}),
		);

		await expect(fetchRefusingRedirects(endpoint)).rejects.toThrow(
			/refuse redirects/,
		);
		expect(mockedFetch.mock.calls.length).toBeGreaterThan(1);
	});

	it("refuses a same-hostname redirect on another port when match is origin", async () => {
		mockedFetch.mockResolvedValueOnce(
			new Response("", {
				status: 307,
				headers: { location: "https://idp.example:8443/final-token" },
			}),
		);

		await expect(
			fetchRefusingRedirects(endpoint, undefined, { match: "origin" }),
		).rejects.toThrow(/refuse redirects/);
		expect(mockedFetch).toHaveBeenCalledTimes(1);
	});

	it("follows a same-origin redirect with cookies when match is origin", async () => {
		mockedFetch
			.mockResolvedValueOnce(
				new Response("", {
					status: 307,
					headers: [
						["location", "https://idp.example/final-token"],
						["set-cookie", "trace=abc; Path=/"],
					],
				}),
			)
			.mockResolvedValueOnce(new Response(null, { status: 200 }));

		await fetchRefusingRedirects(endpoint, undefined, { match: "origin" });

		expect(mockedFetch).toHaveBeenCalledTimes(2);
		const init = mockedFetch.mock.calls[1]?.[1] as RequestInit;
		expect(new Headers(init.headers).get("cookie")).toBe("trace=abc");
	});

	it("fetchSameHostRedirects follows a same-host redirect, forwards cookies and returns the final response", async () => {
		mockedFetch
			.mockResolvedValueOnce(
				new Response("", {
					status: 302,
					headers: [
						["location", "/jwks"],
						["set-cookie", "trace=abc; Path=/"],
						["set-cookie", "extra=1; Path=/"],
					],
				}),
			)
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ keys: [] }), {
					status: 200,
					headers: { "content-type": "application/json" },
				}),
			);

		const response = await fetchSameHostRedirects(
			"https://idp.example/jwks-start",
			{
				headers: new Headers({ accept: "application/json" }),
				redirect: "manual",
			},
		);

		expect(response.status).toBe(200);
		expect(await response.json()).toEqual({ keys: [] });
		expect(mockedFetch).toHaveBeenCalledTimes(2);
		expect(mockedFetch.mock.calls[1]?.[0]).toBe("https://idp.example/jwks");
		const secondInit = mockedFetch.mock.calls[1]?.[1] as RequestInit;
		expect(new Headers(secondInit.headers).get("cookie")).toBe(
			"trace=abc; extra=1",
		);
		expect(new Headers(secondInit.headers).get("accept")).toBe(
			"application/json",
		);
	});

	it("fetchSameHostRedirects refuses a different-host redirect", async () => {
		mockedFetch.mockResolvedValueOnce(
			new Response("", {
				status: 302,
				headers: { location: "http://169.254.169.254/latest" },
			}),
		);

		await expect(
			fetchSameHostRedirects("https://idp.example/jwks-start"),
		).rejects.toThrow(/refuse redirects/);
		expect(mockedFetch).toHaveBeenCalledTimes(1);
	});
});
