# Recipes for `google-auth-edge`

Copy-paste recipes for Cloudflare Workers, Hono, Deno, Bun, and Vercel Edge.

## 1. Hono + Cloudflare Workers Firebase Auth middleware

Supports both single-project and multi-project Firebase setups (for example, iOS and Android apps in separate Firebase projects).

```ts
import { Hono } from "hono";
import { GoogleAuthError, verifyFirebaseIdToken } from "google-auth-edge";

type Bindings = {
  FIREBASE_PROJECT_ID: string; // e.g. "my-ios-app,my-android-app"
};

type Variables = {
  uid: string;
};

const app = new Hono<{ Bindings: Bindings; Variables: Variables }>();

app.use("/v1/*", async (c, next) => {
  const raw = c.req.header("authorization") ?? "";
  const match = /^Bearer\s+(\S+)$/i.exec(raw.trim());
  if (!match) {
    return c.json({ error: "missing_bearer_token" }, 401);
  }

  const projectIds = c.env.FIREBASE_PROJECT_ID.split(",")
    .map((id) => id.trim())
    .filter(Boolean);

  try {
    const user = await verifyFirebaseIdToken(match[1], {
      projectId: projectIds,
    });
    c.set("uid", user.uid);
    return next();
  } catch (err) {
    if (err instanceof GoogleAuthError) {
      return c.json({ error: err.code.toLowerCase() }, 401);
    }
    return c.json({ error: "invalid_token" }, 401);
  }
});

app.get("/v1/me", (c) => {
  return c.json({ uid: c.get("uid") });
});

export default app;
```

## 2. Cloudflare Workers FCM HTTP v1 push sender

Uses `createKvCache(env.TOKEN_KV)` with `ctx` so tokens are shared across isolates, KV's 60-second minimum TTL is enforced, and `ctx.waitUntil` is bound safely.

```ts
import { createKvCache, getAccessToken } from "google-auth-edge";

interface Env {
  FCM_SERVICE_ACCOUNT: string;
  TOKEN_KV: KVNamespace;
}

export async function sendPush(
  env: Env,
  ctx: ExecutionContext,
  projectId: string,
  deviceToken: string,
  title: string,
  body: string,
): Promise<Response> {
  const { accessToken } = await getAccessToken({
    credentials: env.FCM_SERVICE_ACCOUNT,
    scope: "https://www.googleapis.com/auth/firebase.messaging",
    cache: createKvCache(env.TOKEN_KV),
    ctx,
    timeoutMs: 10_000,
  });

  return fetch(
    `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/messages:send`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        message: {
          token: deviceToken,
          notification: { title, body },
          android: { priority: "HIGH", ttl: "3600s" },
        },
      }),
    },
  );
}
```

## 3. Google Play Developer API, GA4 Data API, or Sheets API

`createGoogleAuthClient` caches tokens, preserves existing `Request` headers, and retries once automatically on HTTP 401.

```ts
import { createGoogleAuthClient, createKvCache } from "google-auth-edge";

export function createPlayClient(env: {
  PLAY_SERVICE_ACCOUNT: string;
  TOKEN_KV: KVNamespace;
}, ctx: ExecutionContext) {
  return createGoogleAuthClient({
    credentials: env.PLAY_SERVICE_ACCOUNT,
    scope: "https://www.googleapis.com/auth/androidpublisher",
    cache: createKvCache(env.TOKEN_KV),
    ctx,
  });
}

// Usage:
// const play = createPlayClient(env, ctx);
// const res = await play.fetch(
//   `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${pkg}/purchases/subscriptionsv2/tokens/${token}`,
// );
```

## 4. Migrating from `google-auth-library` on Cloudflare Workers

Before (pulls Node built-ins / `gaxios` / `gtoken`):

```ts
import { JWT } from "google-auth-library";

const client = new JWT({
  email: sa.client_email,
  key: sa.private_key,
  scopes: ["https://www.googleapis.com/auth/analytics.readonly"],
});
const { token } = await client.getAccessToken();
```

After (zero dependencies, Web Crypto, in-flight coalescing, KV cache):

```ts
import { createKvCache, getAccessToken } from "google-auth-edge";

const { accessToken } = await getAccessToken({
  credentials: env.GOOGLE_SERVICE_ACCOUNT_JSON,
  scope: "https://www.googleapis.com/auth/analytics.readonly",
  cache: createKvCache(env.TOKEN_KV),
  ctx,
});
```

## 5. Migrating from `firebase-admin` `verifyIdToken()` on Cloudflare Workers

Before (requires Node.js APIs and cannot run natively on Workers):

```ts
import { getAuth } from "firebase-admin/auth";

const decoded = await getAuth().verifyIdToken(bearerToken);
const uid = decoded.uid;
```

After (no service account needed, JWKS cached with `Cache-Control` and rotation cooldown):

```ts
import { verifyFirebaseIdToken } from "google-auth-edge";

const decoded = await verifyFirebaseIdToken(bearerToken, {
  projectId: env.FIREBASE_PROJECT_ID, // string or string[]
});
const uid = decoded.uid;
```

## 6. Verifying Firebase session cookies (`__session`) in Hono

Uses zero-dependency X.509 PEM certificate parsing against `https://www.googleapis.com/identitytoolkit/v3/relyingparty/publicKeys` and binds `iss` strictly to `https://session.firebase.google.com/<matched-aud>`.

```ts
import { Hono } from "hono";
import { getCookie } from "hono/cookie";
import { GoogleAuthError, verifyFirebaseSessionCookie } from "google-auth-edge";

const app = new Hono<{ Bindings: { FIREBASE_PROJECT_ID: string }; Variables: { uid: string } }>();

app.use("/app/*", async (c, next) => {
  const cookie = getCookie(c, "__session");
  if (!cookie) return c.json({ error: "missing_session" }, 401);

  try {
    const user = await verifyFirebaseSessionCookie(cookie, {
      projectId: c.env.FIREBASE_PROJECT_ID,
    });
    c.set("uid", user.uid);
    return next();
  } catch (err) {
    return c.json({ error: err instanceof GoogleAuthError ? err.code.toLowerCase() : "invalid_session" }, 401);
  }
});
```

## 7. Unit testing with Web Crypto RSA keys (Vitest or Bun)

Reset caches between tests so each test starts cold.

```ts
import { beforeEach, expect, test } from "vitest";
import { clearDefaultCaches, clearJwksCache, getAccessToken } from "google-auth-edge";

beforeEach(() => {
  clearDefaultCaches();
  clearJwksCache();
});

test("exchanges an RS256 JWT assertion", async () => {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const b64 = btoa(String.fromCharCode(...pkcs8)).match(/.{1,64}/g)!.join("\n");
  const pem = `-----BEGIN PRIVATE KEY-----\n${b64}\n-----END PRIVATE KEY-----\n`;

  const result = await getAccessToken({
    credentials: { client_email: "svc@test.iam.gserviceaccount.com", private_key: pem },
    scope: "https://www.googleapis.com/auth/firebase.messaging",
    fetch: async () =>
      new Response(JSON.stringify({ access_token: "tok", expires_in: 3600, token_type: "Bearer" }), {
        headers: { "content-type": "application/json" },
      }),
  });

  expect(result.accessToken).toBe("tok");
});
```
