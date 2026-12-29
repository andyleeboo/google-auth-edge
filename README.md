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

### 5. Verify Firebase Auth ID tokens (no service account, single or multi-project)

```ts
import { verifyFirebaseIdToken } from "google-auth-edge";

const user = await verifyFirebaseIdToken(bearerToken, {
  projectId: ["my-ios-firebase-project", "my-android-firebase-project"],
  // allowUnsignedEmulatorTokens: true, // Local emulator only; defaults to false.
});
console.log(user.uid, user.email);
```

### 6. Hono + Cloudflare Workers Firebase Auth middleware

```ts
import { Hono } from "hono";
import { GoogleAuthError, verifyFirebaseIdToken } from "google-auth-edge";

const app = new Hono<{ Bindings: { FIREBASE_PROJECT_ID: string }; Variables: { uid: string } }>();

app.use("/v1/*", async (c, next) => {
  const match = /^Bearer\s+(\S+)$/i.exec((c.req.header("authorization") ?? "").trim());
  if (!match) return c.json({ error: "missing_token" }, 401);

  try {
    const projectIds = c.env.FIREBASE_PROJECT_ID.split(",").map((s) => s.trim()).filter(Boolean);
    const user = await verifyFirebaseIdToken(match[1], { projectId: projectIds });
    c.set("uid", user.uid);
    return next();
  } catch (err) {
    return c.json({ error: err instanceof GoogleAuthError ? err.code.toLowerCase() : "invalid_token" }, 401);
  }
});
```

### 7. Mint a Google OIDC ID token for private Cloud Run

```ts
import { getIdToken } from "google-auth-edge";

const { idToken } = await getIdToken({
  credentials: serviceAccountJson,
  targetAudience: "https://private-service-xyz.a.run.app",
});
```

### 8. Verify Firebase session cookies (no service account)

```ts
import { verifyFirebaseSessionCookie } from "google-auth-edge";

const session = await verifyFirebaseSessionCookie(cookieValue, {
  projectId: "my-firebase-project", // string or readonly string[]
});
console.log(session.uid);
```

## Migrating from `google-auth-library` and `firebase-admin`

| Node.js pattern | Edge replacement with `google-auth-edge` |
| --- | --- |
| `new JWT({ email, key, scopes }).getAccessToken()` | `getAccessToken({ credentials, scope, cache: createKvCache(env.KV), ctx })` |
| `getAuth().verifyIdToken(token)` | `verifyFirebaseIdToken(token, { projectId })` |
| `getAuth().verifySessionCookie(cookie)` | `verifyFirebaseSessionCookie(cookie, { projectId })` |
| `new OAuth2Client().verifyIdToken({ idToken, audience })` | `verifyGoogleIdToken(idToken, { audience })` |
| `new JWT(...).fetchIdToken(targetAudience)` | `getIdToken({ credentials, targetAudience })` |
| `auth.request({ url })` | `createGoogleAuthClient({ credentials, scope }).fetch(url)` |

See [docs/recipes.md](./docs/recipes.md) for full migration and unit-testing examples.

## AI Coding Agents

This repository ships machine-readable documentation and agent tooling:

- [`llms.txt`](./llms.txt) - concise, single-file LLM reference (included in the npm package).
- [`AGENTS.md`](./AGENTS.md) - integration rules for coding agents (included in the npm package).
- [`context7.json`](./context7.json) - Context7 indexing config and guardrails.
- [`docs/recipes.md`](./docs/recipes.md) - copy-paste Hono, FCM, Google Play, GA4, migration, and test recipes.
- [`skills/google-auth-edge/SKILL.md`](./skills/google-auth-edge/SKILL.md) - declarative agent skill (`npx skills add andyleeboo/google-auth-edge`).

## API Reference

| Export | Purpose |
| --- | --- |
| `getAccessToken(options)` | Exchange a service account key for a cached OAuth2 access token |
| `getAuthHeaders(options)` | Return `{ Authorization: "Bearer <token>" }` headers |
| `getIdToken(options)` | Exchange a service account key for a cached OIDC ID token (`target_audience`) |
| `createGoogleAuthClient(options)` | Reusable client with `getAccessToken`, `getAuthHeaders`, `getIdToken`, and `fetch` (single 401 retry) |
| `verifyGoogleIdToken(token, options)` | Verify Google Sign-In / OIDC RS256 ID tokens against Google JWKS |
| `verifyFirebaseIdToken(token, options)` | Verify Firebase Auth RS256 ID tokens against Secure Token JWKS |
| `verifyFirebaseSessionCookie(cookie, options)` | Verify Firebase Auth session cookies against Identity Toolkit X.509 certs |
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

## Related Edge Packages

- [`apple-auth-edge`](https://github.com/andyleeboo/apple-auth-edge) - zero-dependency Apple APNs, App Store Connect, StoreKit 2 JWS (pinned Apple Root CA-G3 x5c), and Sign in with Apple auth for edge runtimes.
- [`fcm-edge`](https://github.com/andyleeboo/fcm-edge) - edge-native FCM HTTP v1 push client built on `google-auth-edge`.

## Security

See [SECURITY.md](./SECURITY.md) for private vulnerability reporting.

## License

MIT - see [LICENSE](./LICENSE).
