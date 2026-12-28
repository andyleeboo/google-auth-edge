# google-auth-edge

[![CI](https://github.com/andyleeboo/google-auth-edge/actions/workflows/ci.yml/badge.svg)](https://github.com/andyleeboo/google-auth-edge/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/google-auth-edge)](https://www.npmjs.com/package/google-auth-edge)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

Zero-dependency Google Cloud and Firebase OAuth2/JWT authentication built solely on standard Web APIs (`crypto.subtle`, `fetch`, `AbortController`).

Runs identically on **Cloudflare Workers**, **Supabase Edge (Deno)**, **Vercel Edge**, **Bun**, and **Node.js 20+**.

## Why `google-auth-edge`?

Official `google-auth-library` relies on Node.js built-ins and is heavy for Edge runtimes. Earlier Web Crypto helpers like `web-auth-library` have been unmaintained since 2023 and leave common Workers issues unresolved.

`google-auth-edge` fixes those gaps with:

- **Zero runtime dependencies** and zero `node:*`, `Buffer`, or `process.env` calls in the bundle.
- **Safe Cloudflare Workers caching** with `createKvCache` (enforces KV's 60-second minimum TTL) and `ctx.waitUntil` binding that avoids `TypeError: Illegal invocation`.
- **In-flight request coalescing** so concurrent cold-start calls share a single Google OAuth token exchange.
- **Domain-Wide Delegation** via the `subject` (`sub`) claim.
- **Service-account-free verification** for Google Sign-In / Pub/Sub OIDC ID tokens and Firebase Auth ID tokens, with `Cache-Control` JWKS caching and key-rotation refresh cooldown.
- **Dual ESM and CJS builds** with strict TypeScript types.

## Install

```bash
npm install google-auth-edge
```

## Quickstart

### 1. Cloudflare Workers with KV cache (FCM, Play, GA4, Sheets)

```ts
import { createKvCache, getAccessToken } from "google-auth-edge";

interface Env {
  GOOGLE_SERVICE_ACCOUNT_JSON: string;
  TOKEN_KV: KVNamespace;
}

export default {
  async fetch(_request: Request, env: Env, ctx: ExecutionContext) {
    const { accessToken } = await getAccessToken({
      credentials: env.GOOGLE_SERVICE_ACCOUNT_JSON,
      scope: "https://www.googleapis.com/auth/firebase.messaging",
      cache: createKvCache(env.TOKEN_KV),
      ctx,
    });

    return Response.json({ ok: true, hasToken: Boolean(accessToken) });
  },
};
```

### 2. High-level authenticated `fetch` with automatic 401 retry

```ts
import { createGoogleAuthClient } from "google-auth-edge";

const google = createGoogleAuthClient({
  credentials: serviceAccountJson,
  scope: "https://www.googleapis.com/auth/analytics.readonly",
});

const response = await google.fetch(
  "https://analyticsdata.googleapis.com/v1beta/properties/123456:runReport",
  {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ dateRanges: [{ startDate: "7daysAgo", endDate: "today" }] }),
  },
);
```

### 3. Google Workspace Domain-Wide Delegation (`subject`)

```ts
import { getAccessToken } from "google-auth-edge";

const { accessToken } = await getAccessToken({
  credentials: serviceAccountJson,
  scope: "https://www.googleapis.com/auth/gmail.send",
  subject: "user@your-domain.com",
});
```

### 4. Verify Google Sign-In or Pub/Sub OIDC tokens (no service account)

```ts
import { verifyGoogleIdToken } from "google-auth-edge";

const payload = await verifyGoogleIdToken(idToken, {
  audience: "123456-abc.apps.googleusercontent.com",
  requireEmailVerified: true,
});
console.log(payload.sub, payload.email);
```

### 5. Verify Firebase Auth ID tokens (no service account)

```ts
import { verifyFirebaseIdToken } from "google-auth-edge";

const user = await verifyFirebaseIdToken(bearerToken, {
  projectId: "my-firebase-project",
  // allowUnsignedEmulatorTokens: true, // Local emulator only; defaults to false.
});
console.log(user.uid, user.email);
```

### 6. Mint a Google OIDC ID token for private Cloud Run

```ts
import { getIdToken } from "google-auth-edge";

const { idToken } = await getIdToken({
  credentials: serviceAccountJson,
  targetAudience: "https://private-service-xyz.a.run.app",
});
```

## API Reference

| Export | Purpose |
| --- | --- |
| `getAccessToken(options)` | Exchange a service account key for a cached OAuth2 access token |
| `getAuthHeaders(options)` | Return `{ Authorization: "Bearer <token>" }` headers |
| `getIdToken(options)` | Exchange a service account key for a cached OIDC ID token (`target_audience`) |
| `createGoogleAuthClient(options)` | Reusable client with `getAccessToken`, `getAuthHeaders`, `getIdToken`, and `fetch` (single 401 retry) |
| `verifyGoogleIdToken(token, options)` | Verify Google Sign-In / OIDC RS256 ID tokens against Google JWKS |
| `verifyFirebaseIdToken(token, options)` | Verify Firebase Auth RS256 ID tokens against Secure Token JWKS |
| `createKvCache(kv, options)` | Cloudflare KV adapter enforcing the 60s minimum `expirationTtl` |
| `MemoryTokenCache` | Bounded per-isolate in-memory `TokenCache` |
| `JwksManager` | JWKS cache with `Cache-Control: max-age` and rotation cooldown |
| `parseServiceAccount(input, tokenUri?)` | Parse and validate service account JSON (with PKCS#8 check) |
| `GoogleAuthError` | Typed error with `code` and optional HTTP `status` |

## Error Codes

`GoogleAuthError.code` is one of:

`INVALID_CREDENTIALS`, `CRYPTO_ERROR`, `TOKEN_EXCHANGE_FAILED`, `JWKS_FETCH_FAILED`, `INVALID_TOKEN`, `TOKEN_EXPIRED`, `TOKEN_NOT_YET_VALID`, `INVALID_AUDIENCE`, `INVALID_ISSUER`, `INVALID_CLAIM`, `KEY_NOT_FOUND`, `TIMEOUT`.

## Private Key Format Note

Web Crypto requires PKCS#8 PEM keys (`-----BEGIN PRIVATE KEY-----`), which Google Cloud JSON key files provide by default. If you have a legacy PKCS#1 key (`-----BEGIN RSA PRIVATE KEY-----`), convert it with:

```bash
openssl pkcs8 -topk8 -nocrypt -in key.pem -out key-pkcs8.pem
```

## Security

See [SECURITY.md](./SECURITY.md) for private vulnerability reporting.

## License

MIT - see [LICENSE](./LICENSE).
