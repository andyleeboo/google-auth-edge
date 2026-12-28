---
name: google-auth-edge
description: Use zero-dependency Web Crypto Google Cloud and Firebase OAuth2/JWT authentication on Cloudflare Workers, Deno, Bun, Vercel Edge, and Node.js 20+. Reach for this skill when implementing FCM HTTP v1 push auth, Google Play/GA4/Sheets/Drive API auth, Cloud Run OIDC tokens, Google Sign-In/Pub/Sub verification, Firebase ID token verification (single or multi-project), or replacing google-auth-library / firebase-admin / jose on edge runtimes.
---

# google-auth-edge

Zero-dependency Google Cloud and Firebase auth built strictly on standard Web APIs (`crypto.subtle`, `fetch`, `AbortController`).

## Install

```bash
npm install google-auth-edge
```

## Choose the right helper

| Task | Function | Key options |
| --- | --- | --- |
| Mint OAuth2 access token (FCM, Play, GA4, Sheets, Gmail) | `getAccessToken` | `credentials`, `scope`, optional `subject`, `cache`, `ctx` |
| Get `{ Authorization: "Bearer ..." }` header | `getAuthHeaders` | Same as `getAccessToken` |
| Authenticated `fetch` with automatic single 401 retry | `createGoogleAuthClient` | `credentials`, `scope` or `targetAudience`, `cache`, `ctx` |
| Mint OIDC ID token for private Cloud Run | `getIdToken` | `credentials`, `targetAudience`, optional `includeEmail` |
| Verify Google Sign-In or Pub/Sub OIDC token | `verifyGoogleIdToken` | `audience`, optional `hostedDomain`, `nonce`, `requireEmailVerified` |
| Verify Firebase Auth ID token (no service account) | `verifyFirebaseIdToken` | `projectId` (`string` or `string[]`), optional `clockToleranceSeconds` |
| Verify Firebase Auth session cookie (no service account) | `verifyFirebaseSessionCookie` | `projectId` (`string` or `string[]`), uses Identity Toolkit X.509 certs |
| Share token cache across Cloudflare Workers isolates | `createKvCache(env.KV)` | Pass `ctx` alongside it so `waitUntil` is bound safely |

## Critical rules

- Always pass `ctx` alongside `createKvCache(env.TOKEN_KV)` on Cloudflare Workers to avoid `TypeError: Illegal invocation` and enforce KV's 60s minimum TTL.
- Fail closed with HTTP 401 whenever `verifyFirebaseIdToken` or `verifyGoogleIdToken` throws `GoogleAuthError`. Never fall back to a client-supplied `uid`.
- For apps spanning multiple Firebase projects (for example, iOS and Android in separate projects), pass `projectId: [projA, projB]`. `iss` is strictly bound to the matched `aud`.
- Never enable `allowUnsignedEmulatorTokens: true` in production.
- Private keys must be PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`), which Google Cloud JSON key files provide by default.
- Non-localhost `tokenUri` and `jwksUri` endpoints must use `https://`.

## Reset caches in tests

Call `clearDefaultCaches()` and `clearJwksCache()` in `beforeEach` when writing Vitest or Bun unit tests.

## More recipes

See `docs/recipes.md` and `llms.txt` in the repository for complete Hono, FCM HTTP v1, Google Play, migration, and unit-testing examples.
