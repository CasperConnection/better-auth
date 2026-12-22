// cspell:ignore workerd
import type {
	BetterFetchOption,
	BetterFetchResponse,
} from "@better-fetch/fetch";
import { betterFetch } from "@better-fetch/fetch";
import { BetterAuthError } from "../error";

const httpRedirectStatuses = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECT_HOPS = 10;

export type SameHostRedirectPolicy = "host" | "origin";

export type SameHostRedirectOptions = {
	/**
	 * How a redirect target is matched against the initial URL:
	 * - `"host"` (default): same hostname; the port is not compared and an
	 *   HTTPS endpoint is never downgraded to HTTP.
	 * - `"origin"`: same protocol, hostname and port.
	 */
	match?: SameHostRedirectPolicy;
	/** Maximum number of redirects to follow before refusing. */
	maxRedirects?: number;
};

type RedirectCapture = {
	location: string | null;
	setCookies: string[];
};

type CookieEntry = {
	name: string;
	value: string;
	path: string;
	domain: string;
	secure: boolean;
};

/**
 * Whether a response from a `redirect: "manual"` fetch is a redirect.
 *
 * Node/undici exposes the real 3xx status. Spec-compliant runtimes (Cloudflare
 * Workers, Deno, browsers) return an opaque-redirect filtered response with
 * status 0 and type `"opaqueredirect"`, so the status alone is not enough.
 */
function isRedirectResponse(response: Response): boolean {
	return (
		response.type === "opaqueredirect" ||
		httpRedirectStatuses.has(response.status)
	);
}

function redirectRefused(endpoint: string): BetterAuthError {
	return new BetterAuthError(
		`The OAuth endpoint "${endpoint}" returned an HTTP redirect. Server-side OAuth fetches refuse redirects to prevent SSRF; configure the final endpoint URL.`,
	);
}

/**
 * Whether a redirect target is allowed by the configured policy.
 *
 * The default `"host"` policy only follows redirects that stay on the host
 * being queried. The port is not compared (a security appliance may bounce the
 * request to the provider on another port of the same host), but the scheme
 * must be http(s) and an HTTPS endpoint is never downgraded to cleartext.
 * The `"origin"` policy additionally requires the same port and scheme.
 */
function isAllowedRedirect(
	origin: URL,
	target: URL,
	match: SameHostRedirectPolicy,
): boolean {
	if (match === "origin") return target.origin === origin.origin;
	if (target.protocol !== "http:" && target.protocol !== "https:") {
		return false;
	}
	if (origin.protocol === "https:" && target.protocol !== "https:") {
		return false;
	}
	return target.hostname.toLowerCase() === origin.hostname.toLowerCase();
}

function readSetCookies(headers: Headers): string[] {
	const getSetCookie = (headers as Headers & { getSetCookie?: () => string[] })
		.getSetCookie;
	if (typeof getSetCookie === "function") {
		return getSetCookie.call(headers);
	}
	const combined = headers.get("set-cookie");
	if (!combined) return [];
	// Older runtimes fold multiple Set-Cookie headers into one comma-separated
	// value. Split before each `name=` that follows a comma, leaving the comma
	// inside Expires dates alone.
	return combined.split(/,(?=\s*[^;=,\s]+=)/);
}

function headersToRecord(
	headers: BetterFetchOption["headers"],
): Record<string, string | undefined> {
	const record: Record<string, string | undefined> = {};
	if (!headers) return record;
	if (headers instanceof Headers) {
		headers.forEach((value, key) => {
			record[key.toLowerCase()] = value;
		});
		return record;
	}
	for (const [key, value] of Object.entries(headers)) {
		if (typeof value === "string") record[key.toLowerCase()] = value;
	}
	return record;
}

function domainMatches(host: string, domain: string): boolean {
	return host === domain || host.endsWith(`.${domain}`);
}

function defaultCookiePath(requestPath: string): string {
	if (!requestPath.startsWith("/")) return "/";
	const lastSlash = requestPath.lastIndexOf("/");
	return lastSlash <= 0 ? "/" : requestPath.slice(0, lastSlash);
}

function pathMatches(requestPath: string, cookiePath: string): boolean {
	if (requestPath === cookiePath) return true;
	if (!requestPath.startsWith(cookiePath)) return false;
	return (
		cookiePath.endsWith("/") || requestPath.charAt(cookiePath.length) === "/"
	);
}

function parseSetCookie(
	header: string,
	requestUrl: URL,
): { entry: CookieEntry; removed: boolean } | null {
	const [pair, ...rawAttributes] = header.split(";");
	if (!pair) return null;
	const separator = pair.indexOf("=");
	if (separator <= 0) return null;
	const name = pair.slice(0, separator).trim();
	const value = pair.slice(separator + 1).trim();
	if (!name) return null;

	let path: string | null = null;
	let domain: string | null = null;
	let secure = false;
	let removed = false;

	for (const rawAttribute of rawAttributes) {
		const attribute = rawAttribute.trim();
		if (!attribute) continue;
		const equals = attribute.indexOf("=");
		const key = (equals === -1 ? attribute : attribute.slice(0, equals))
			.trim()
			.toLowerCase();
		const attributeValue =
			equals === -1 ? "" : attribute.slice(equals + 1).trim();
		if (key === "path") {
			if (attributeValue.startsWith("/")) path = attributeValue;
		} else if (key === "domain") {
			domain = attributeValue.replace(/^\./, "").toLowerCase() || null;
		} else if (key === "secure") {
			secure = true;
		} else if (key === "max-age") {
			const seconds = Number(attributeValue);
			if (Number.isFinite(seconds) && seconds <= 0) removed = true;
		} else if (key === "expires") {
			const expiresAt = Date.parse(attributeValue);
			if (Number.isFinite(expiresAt) && expiresAt <= Date.now()) {
				removed = true;
			}
		}
	}

	const host = requestUrl.hostname.toLowerCase();
	if (domain !== null && !domainMatches(host, domain)) return null;

	return {
		entry: {
			name,
			value,
			path: path ?? defaultCookiePath(requestUrl.pathname),
			domain: domain ?? host,
			secure,
		},
		removed: removed || value === "",
	};
}

function applySetCookies(
	jar: CookieEntry[],
	setCookies: string[],
	requestUrl: URL,
): void {
	for (const header of setCookies) {
		const parsed = parseSetCookie(header, requestUrl);
		if (!parsed) continue;
		const { entry, removed } = parsed;
		const existingIndex = jar.findIndex(
			(cookie) =>
				cookie.name === entry.name &&
				cookie.path === entry.path &&
				cookie.domain === entry.domain,
		);
		if (removed) {
			if (existingIndex !== -1) jar.splice(existingIndex, 1);
			continue;
		}
		if (existingIndex === -1) jar.push(entry);
		else jar[existingIndex] = entry;
	}
}

function buildCookieHeader(
	jar: CookieEntry[],
	target: URL,
	existing: string | null | undefined,
): string | null {
	const pairs = new Map<string, string>();
	if (existing) {
		for (const part of existing.split(";")) {
			const separator = part.indexOf("=");
			if (separator <= 0) continue;
			pairs.set(
				part.slice(0, separator).trim(),
				part.slice(separator + 1).trim(),
			);
		}
	}

	const host = target.hostname.toLowerCase();
	for (const cookie of jar) {
		if (cookie.secure && target.protocol !== "https:") continue;
		if (!domainMatches(host, cookie.domain)) continue;
		if (!pathMatches(target.pathname, cookie.path)) continue;
		pairs.set(cookie.name, cookie.value);
	}

	if (pairs.size === 0) return null;
	return Array.from(pairs, ([name, value]) => `${name}=${value}`).join("; ");
}

function headersForHop(
	options: BetterFetchOption | undefined,
	cookies: CookieEntry[],
	targetUrl: URL,
): Record<string, string | undefined> {
	return withCookieHeader(
		headersToRecord(options?.headers),
		cookies,
		targetUrl,
	);
}

function withCookieHeader(
	baseHeaders: Record<string, string | undefined>,
	cookies: CookieEntry[],
	targetUrl: URL,
): Record<string, string> {
	const headers: Record<string, string> = {};
	for (const [key, value] of Object.entries(baseHeaders)) {
		if (key !== "cookie" && typeof value === "string") headers[key] = value;
	}
	const cookieHeader = buildCookieHeader(
		cookies,
		targetUrl,
		baseHeaders.cookie,
	);
	if (cookieHeader) headers.cookie = cookieHeader;
	return headers;
}

function isNonReplayableBody(body: unknown): boolean {
	if (!body || typeof body !== "object") return false;
	// A stream body is consumed by the first request and cannot be sent again.
	return "pipeTo" in body || "getReader" in body;
}

async function fetchRefusingRedirectsOnce<T>(
	url: string,
	options?: BetterFetchOption,
): Promise<BetterFetchResponse<T>> {
	let redirected = false;
	const onError = options?.onError;
	const result = await betterFetch<T>(url, {
		...options,
		redirect: "manual",
		async onError(context) {
			if (isRedirectResponse(context.response)) redirected = true;
			await onError?.(context);
		},
	}).catch((error) => {
		if (redirected) throw redirectRefused(url);
		throw error;
	});
	if (redirected) throw redirectRefused(url);
	return result;
}

/**
 * betterFetch for server-side OAuth requests that lets an endpoint redirect
 * only within its own host.
 *
 * A redirect is followed when its Location targets the same hostname as the
 * initial request (and does not downgrade HTTPS to HTTP). Redirects to any
 * other host are refused to prevent SSRF, as are opaque redirects (whose
 * Location cannot be read), redirects without a Location and chains longer
 * than {@link MAX_REDIRECT_HOPS}. Every refusal throws a {@link BetterAuthError}.
 *
 * Deployments behind a security appliance can see a request answered with a
 * same-host redirect that sets a trace cookie. The redirected request replays
 * the original method, body and headers (as a 307/308 would), and the Cookie
 * header carries both the caller's cookies and any cookies set by earlier
 * redirect responses in the chain.
 */
export async function fetchRefusingRedirects<T>(
	url: string,
	options?: BetterFetchOption,
	redirectOptions?: SameHostRedirectOptions,
): Promise<BetterFetchResponse<T>> {
	let initialUrl: URL;
	try {
		initialUrl = new URL(url);
	} catch {
		// Relative endpoints are resolved by betterFetch itself; without an
		// absolute origin there is no host to compare against, so keep the
		// single-request behavior that refuses any redirect.
		return fetchRefusingRedirectsOnce<T>(url, options);
	}

	const match = redirectOptions?.match ?? "host";
	const maxRedirects = redirectOptions?.maxRedirects ?? MAX_REDIRECT_HOPS;
	const cookies: CookieEntry[] = [];
	let currentUrl = initialUrl;

	for (let hop = 0; hop <= maxRedirects; hop++) {
		const capture: { redirect: RedirectCapture | null } = { redirect: null };
		let result!: BetterFetchResponse<T>;
		try {
			result = await betterFetch<T>(currentUrl.href, {
				...options,
				headers: headersForHop(options, cookies, currentUrl),
				redirect: "manual",
				async onError(context) {
					if (isRedirectResponse(context.response)) {
						capture.redirect = {
							location: context.response.headers.get("location"),
							setCookies: readSetCookies(context.response.headers),
						};
						return;
					}
					await options?.onError?.(context);
				},
			});
		} catch (error) {
			if (!capture.redirect) throw error;
		}

		const redirect = capture.redirect;
		if (!redirect) return result;

		applySetCookies(cookies, redirect.setCookies, currentUrl);

		if (hop === maxRedirects || !redirect.location) {
			throw redirectRefused(url);
		}
		let nextUrl: URL;
		try {
			nextUrl = new URL(redirect.location, currentUrl);
		} catch {
			throw redirectRefused(url);
		}
		if (!isAllowedRedirect(initialUrl, nextUrl, match)) {
			throw redirectRefused(url);
		}
		if (isNonReplayableBody(options?.body)) {
			throw redirectRefused(url);
		}
		currentUrl = nextUrl;
	}

	throw redirectRefused(url);
}

/**
 * Native-`fetch` counterpart of {@link fetchRefusingRedirects} that resolves
 * to the final `Response`. Follows the same redirect policy and forwards
 * cookies set by redirect responses in the `Cookie` header, so callers that
 * need a raw `Response` (for example jose's `customFetch` for a remote JWKS)
 * get the same behavior.
 */
export async function fetchSameHostRedirects(
	url: string,
	init: RequestInit = {},
	redirectOptions?: SameHostRedirectOptions,
): Promise<Response> {
	let initialUrl: URL;
	try {
		initialUrl = new URL(url);
	} catch {
		// Without an absolute origin there is no host to compare against.
		return fetch(url, { ...init, redirect: "manual" });
	}

	const match = redirectOptions?.match ?? "host";
	const maxRedirects = redirectOptions?.maxRedirects ?? MAX_REDIRECT_HOPS;
	const cookies: CookieEntry[] = [];
	const baseHeaders = headersToRecord(new Headers(init.headers));
	let currentUrl = initialUrl;

	for (let hop = 0; hop <= maxRedirects; hop++) {
		const response = await fetch(currentUrl.href, {
			...init,
			headers: withCookieHeader(baseHeaders, cookies, currentUrl),
			redirect: "manual",
		});
		if (!isRedirectResponse(response)) return response;

		const location = response.headers.get("location");
		applySetCookies(cookies, readSetCookies(response.headers), currentUrl);
		// Release the redirect body without waiting on it: some fetch interceptors
		// (e.g. MSW) return a body whose cancel() promise does not settle.
		void response.body?.cancel().catch(() => {});

		if (hop === maxRedirects || !location) {
			throw redirectRefused(url);
		}
		let nextUrl: URL;
		try {
			nextUrl = new URL(location, currentUrl);
		} catch {
			throw redirectRefused(url);
		}
		if (!isAllowedRedirect(initialUrl, nextUrl, match)) {
			throw redirectRefused(url);
		}
		currentUrl = nextUrl;
	}

	throw redirectRefused(url);
}
