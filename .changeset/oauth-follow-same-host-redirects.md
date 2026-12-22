---
"@better-auth/core": patch
"better-auth": patch
---

Server-side OAuth requests (token exchange, refresh, client credentials, introspection, userinfo, JWKS and OIDC discovery) now follow redirects that stay on the endpoint's host, replaying the request and sending back any cookies set by the redirect responses, instead of failing. Redirects to a different host are still refused; discovery with `discoveryHeaders` keeps its same-origin restriction. OIDC discovery's remote JWKS fetches use the same redirect and cookie handling, so ID token verification succeeds behind a security appliance that redirects the JWKS URL.

The OAuth protocol endpoints (`/oauth2/token`, `/oauth2/introspect`, `/oauth2/revoke`, `/oauth2/userinfo`) no longer require an `Origin` header just because a proxy or security appliance attached a cookie (e.g. a WAF trace cookie) to the request. They authenticate the OAuth client, not a browser session.
