import type { Server } from "node:http";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { clientCredentialsToken } from "./client-credentials-token";
import { refreshAccessToken } from "./refresh-access-token";
import {
	validateAuthorizationCode,
	validateToken,
} from "./validate-authorization-code";

/**
 * Drives the real network stack (undici / betterFetch / jose) against a real
 * loopback server. Proves two controls behaviorally:
 *
 * - a redirect to a different host is rejected AND the target is never
 *   connected to (a mocked fetch cannot prove the second part);
 * - a same-host redirect (as a security appliance in front of the provider
 *   issues, with a trace cookie in Set-Cookie) is followed, replaying the POST
 *   body and sending the cookies back.
 */
describe("server-side OAuth redirects", () => {
	let server: Server;
	let baseUrl: string;
	let redirectHostUrl: string;
	let internalHit = false;
	let signedToken: string;
	let applianceStep2Cookie = "";
	let applianceFinalMethod = "";
	let applianceFinalBody = "";
	let applianceFinalCookie = "";

	beforeAll(async () => {
		const { publicKey, privateKey } = await generateKeyPair("RS256", {
			extractable: true,
		});
		const publicJWK = await exportJWK(publicKey);
		publicJWK.kid = "test-key";
		publicJWK.alg = "RS256";
		signedToken = await new SignJWT({ sub: "user" })
			.setProtectedHeader({ alg: "RS256", kid: "test-key" })
			.setIssuedAt()
			.setExpirationTime("1h")
			.sign(privateKey);

		server = createServer((req, res) => {
			const path = (req.url ?? "/").split("?")[0];
			if (path === "/redirecting-token" || path === "/redirecting-jwks") {
				// `redirectHostUrl` is `localhost` while the suite calls the
				// server through `127.0.0.1`, so this is a different-host
				// redirect even though both resolve to the same listener.
				const target =
					path === "/redirecting-jwks" ? "/internal-jwks" : "/internal-token";
				res.writeHead(302, { location: `${redirectHostUrl}${target}` });
				res.end();
				return;
			}
			if (path === "/internal-token") {
				internalHit = true;
				res.writeHead(200, { "content-type": "application/json" });
				res.end(
					JSON.stringify({
						access_token: "leaked-internal-token",
						token_type: "Bearer",
					}),
				);
				return;
			}
			if (path === "/internal-jwks") {
				internalHit = true;
				res.writeHead(200, { "content-type": "application/json" });
				res.end(JSON.stringify({ keys: [publicJWK] }));
				return;
			}
			if (path === "/appliance-token") {
				res.writeHead(307, {
					location: `${baseUrl}/appliance-token-step2`,
					"set-cookie": "trace=step1; Path=/; HttpOnly",
				});
				res.end();
				return;
			}
			if (path === "/appliance-token-step2") {
				// Record whether the client sent the first trace cookie back.
				applianceStep2Cookie = req.headers.cookie ?? "";
				res.writeHead(307, {
					location: `${baseUrl}/appliance-token-final`,
					"set-cookie": "stamp=step2; Path=/",
				});
				res.end();
				return;
			}
			if (path === "/appliance-token-final") {
				let body = "";
				req.on("data", (chunk) => {
					body += chunk;
				});
				req.on("end", () => {
					applianceFinalMethod = req.method ?? "";
					applianceFinalBody = body;
					applianceFinalCookie = req.headers.cookie ?? "";
					res.writeHead(200, { "content-type": "application/json" });
					res.end(
						JSON.stringify({
							access_token: "appliance-token-value",
							token_type: "Bearer",
						}),
					);
				});
				return;
			}
			res.writeHead(404);
			res.end();
		});

		await new Promise<void>((resolve) =>
			server.listen(0, "127.0.0.1", resolve),
		);
		const { port } = server.address() as AddressInfo;
		baseUrl = `http://127.0.0.1:${port}`;
		redirectHostUrl = `http://localhost:${port}`;
	});

	afterAll(async () => {
		await new Promise<void>((resolve) => server.close(() => resolve()));
	});

	beforeEach(() => {
		internalHit = false;
		applianceStep2Cookie = "";
		applianceFinalMethod = "";
		applianceFinalBody = "";
		applianceFinalCookie = "";
	});

	it("sanity: a client that follows redirects does reach the other host", async () => {
		const response = await fetch(`${baseUrl}/redirecting-token`, {
			redirect: "follow",
		});
		await response.text();
		expect(internalHit).toBe(true);
	});

	it("validateAuthorizationCode rejects a different-host redirect and never connects to it", async () => {
		await expect(
			validateAuthorizationCode({
				code: "auth-code",
				redirectURI: `${baseUrl}/callback`,
				options: { clientId: "client", clientSecret: "secret" },
				tokenEndpoint: `${baseUrl}/redirecting-token`,
			}),
		).rejects.toThrow(/refuse redirects to prevent SSRF/);
		expect(internalHit).toBe(false);
	});

	it("refreshAccessToken rejects a different-host redirect and never connects to it", async () => {
		await expect(
			refreshAccessToken({
				refreshToken: "refresh-token",
				options: { clientId: "client", clientSecret: "secret" },
				tokenEndpoint: `${baseUrl}/redirecting-token`,
			}),
		).rejects.toThrow(/refuse redirects to prevent SSRF/);
		expect(internalHit).toBe(false);
	});

	it("clientCredentialsToken rejects a different-host redirect and never connects to it", async () => {
		await expect(
			clientCredentialsToken({
				options: { clientId: "client", clientSecret: "secret" },
				tokenEndpoint: `${baseUrl}/redirecting-token`,
				scope: "openid",
			}),
		).rejects.toThrow(/refuse redirects to prevent SSRF/);
		expect(internalHit).toBe(false);
	});

	it("validateToken (JWKS) rejects a different-host redirect and never connects to it", async () => {
		await expect(
			validateToken(signedToken, `${baseUrl}/redirecting-jwks`),
		).rejects.toThrow(/refuse redirects to prevent SSRF/);
		expect(internalHit).toBe(false);
	});

	it("follows same-host redirects, replaying the POST and sending Set-Cookie cookies back", async () => {
		const tokens = await validateAuthorizationCode({
			code: "auth-code",
			redirectURI: `${baseUrl}/callback`,
			options: { clientId: "client", clientSecret: "secret" },
			tokenEndpoint: `${baseUrl}/appliance-token`,
		});

		expect(tokens.accessToken).toBe("appliance-token-value");
		expect(applianceStep2Cookie).toContain("trace=step1");
		expect(applianceFinalMethod).toBe("POST");
		expect(applianceFinalBody).toContain("grant_type=authorization_code");
		expect(applianceFinalBody).toContain("code=auth-code");
		expect(applianceFinalCookie).toContain("trace=step1");
		expect(applianceFinalCookie).toContain("stamp=step2");
	});
});
