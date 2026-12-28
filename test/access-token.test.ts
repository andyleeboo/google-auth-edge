import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  clearDefaultCaches,
  createKvCache,
  getAccessToken,
  getAuthHeaders,
  GoogleAuthError,
  MemoryTokenCache,
} from "../src/index.js";
import type { KvNamespaceLike } from "../src/types.js";
import {
  generateTestKeyPair,
  jsonResponse,
  type TestKeyPair,
  verifyTestAssertion,
} from "./helpers.js";

describe("getAccessToken & caching", () => {
  let kp: TestKeyPair;

  beforeAll(async () => {
    kp = await generateTestKeyPair("sa-kid-1");
  });

  beforeEach(() => {
    clearDefaultCaches();
  });

  it("signs a valid RS256 assertion with normalized scope and subject", async () => {
    let capturedAssertion = "";
    const mockFetch = vi.fn<typeof fetch>(async (_url, init) => {
      const params = new URLSearchParams(String(init?.body ?? ""));
      expect(params.get("grant_type")).toBe(
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
      );
      capturedAssertion = params.get("assertion") ?? "";
      return jsonResponse({
        access_token: "ya29.test-token",
        expires_in: 3600,
        token_type: "Bearer",
      });
    });

    const result = await getAccessToken({
      credentials: {
        client_email: "worker@demo.iam.gserviceaccount.com",
        private_key: kp.privateKeyPem,
        private_key_id: kp.kid,
      },
      scope: [
        "https://www.googleapis.com/auth/analytics.readonly",
        "https://www.googleapis.com/auth/firebase.messaging",
        "https://www.googleapis.com/auth/analytics.readonly",
      ],
      subject: "admin@example.com",
      fetch: mockFetch,
    });

    expect(result.accessToken).toBe("ya29.test-token");
    expect(result.tokenType).toBe("Bearer");
    expect(result.expiresIn).toBe(3600);
    expect(mockFetch).toHaveBeenCalledTimes(1);

    const decoded = await verifyTestAssertion(capturedAssertion, kp.publicKey);
    expect(decoded.header).toEqual({
      alg: "RS256",
      typ: "JWT",
      kid: "sa-kid-1",
    });
    expect(decoded.payload["iss"]).toBe("worker@demo.iam.gserviceaccount.com");
    expect(decoded.payload["sub"]).toBe("admin@example.com");
    expect(decoded.payload["scope"]).toBe(
      "https://www.googleapis.com/auth/analytics.readonly https://www.googleapis.com/auth/firebase.messaging",
    );
  });

  it("caches tokens, supports forceRefresh, and skips cache when false", async () => {
    let counter = 0;
    const mockFetch = vi.fn<typeof fetch>(async () => {
      counter += 1;
      return jsonResponse({
        access_token: `tok-${counter}`,
        expires_in: 3600,
        token_type: "Bearer",
      });
    });

    const opts = {
      credentials: {
        client_email: "svc@demo.iam.gserviceaccount.com",
        private_key: kp.privateKeyPem,
      },
      scope: "https://www.googleapis.com/auth/cloud-platform",
      fetch: mockFetch,
    };

    const a = await getAccessToken(opts);
    const b = await getAccessToken(opts);
    expect(a.accessToken).toBe("tok-1");
    expect(b.accessToken).toBe("tok-1");
    expect(mockFetch).toHaveBeenCalledTimes(1);

    const headers = await getAuthHeaders(opts);
    expect(headers).toEqual({ Authorization: "Bearer tok-1" });
    expect(mockFetch).toHaveBeenCalledTimes(1);

    const c = await getAccessToken({ ...opts, forceRefresh: true });
    expect(c.accessToken).toBe("tok-2");
    expect(mockFetch).toHaveBeenCalledTimes(2);

    const d = await getAccessToken({ ...opts, cache: false });
    expect(d.accessToken).toBe("tok-3");
    expect(mockFetch).toHaveBeenCalledTimes(3);
  });

  it("coalesces concurrent in-flight token exchanges", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () => {
      await new Promise((r) => setTimeout(r, 20));
      return jsonResponse({
        access_token: "shared-tok",
        expires_in: 3600,
        token_type: "Bearer",
      });
    });

    const opts = {
      credentials: {
        client_email: "svc@demo.iam.gserviceaccount.com",
        private_key: kp.privateKeyPem,
      },
      scope: "https://www.googleapis.com/auth/androidpublisher",
      fetch: mockFetch,
    };

    const results = await Promise.all([
      getAccessToken(opts),
      getAccessToken(opts),
      getAccessToken(opts),
    ]);
    expect(results.map((r) => r.accessToken)).toEqual([
      "shared-tok",
      "shared-tok",
      "shared-tok",
    ]);
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it("enforces Cloudflare KV 60s minimum TTL and survives detached waitUntil errors", async () => {
    const store = new Map<string, { value: string; ttl?: number }>();
    const kv: KvNamespaceLike = {
      async get(key) {
        return store.get(key)?.value ?? null;
      },
      async put(key, value, options) {
        store.set(key, { value, ttl: options?.expirationTtl });
      },
    };
    const kvCache = createKvCache(kv, { prefix: "test:" });
    await kvCache.set("short", "val", 12);
    expect(store.get("test:short")?.ttl).toBe(60);

    const mockFetch = vi.fn<typeof fetch>(async () =>
      jsonResponse({
        access_token: "worker-tok",
        expires_in: 3600,
        token_type: "Bearer",
      }),
    );

    const detachedWaitUntil = (): void => {
      throw new TypeError("Illegal invocation");
    };

    const res = await getAccessToken({
      credentials: {
        client_email: "worker@demo.iam.gserviceaccount.com",
        private_key: kp.privateKeyPem,
      },
      scope: "https://www.googleapis.com/auth/firebase.messaging",
      cache: kvCache,
      waitUntil: detachedWaitUntil,
      fetch: mockFetch,
    });
    expect(res.accessToken).toBe("worker-tok");

    // Also verify ctx.waitUntil receives a properly bound `this`.
    const backgroundPromises: Promise<unknown>[] = [];
    const ctx = {
      marker: "ok",
      waitUntil(this: { marker: string }, p: Promise<unknown>) {
        if (this.marker !== "ok") {
          throw new TypeError("Illegal invocation");
        }
        backgroundPromises.push(p);
      },
    };

    await getAccessToken({
      credentials: {
        client_email: "worker@demo.iam.gserviceaccount.com",
        private_key: kp.privateKeyPem,
      },
      scope: "https://www.googleapis.com/auth/webmasters.readonly",
      cache: new MemoryTokenCache(),
      ctx,
      fetch: mockFetch,
    });
    await Promise.all(backgroundPromises);
    expect(backgroundPromises.length).toBe(1);
  });

  it("evicts oldest entries in bounded MemoryTokenCache", () => {
    const cache = new MemoryTokenCache(2);
    cache.set("k1", "v1", 60);
    cache.set("k2", "v2", 60);
    cache.set("k3", "v3", 60);
    expect(cache.get("k1")).toBeNull();
    expect(cache.get("k2")).toBe("v2");
    expect(cache.get("k3")).toBe("v3");
  });

  it("throws GoogleAuthError on HTTP errors and request timeout", async () => {
    const errFetch = vi.fn<typeof fetch>(async () =>
      new Response('{"error":"invalid_grant"}', { status: 400 }),
    );

    await expect(
      getAccessToken({
        credentials: {
          client_email: "svc@demo.iam.gserviceaccount.com",
          private_key: kp.privateKeyPem,
        },
        scope: "https://www.googleapis.com/auth/cloud-platform",
        fetch: errFetch,
      }),
    ).rejects.toMatchObject({
      name: "GoogleAuthError",
      code: "TOKEN_EXCHANGE_FAILED",
      status: 400,
    });

    const slowFetch = vi.fn<typeof fetch>(
      (_url, init) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(new DOMException("Aborted", "AbortError"));
          });
        }),
    );

    try {
      await getAccessToken({
        credentials: {
          client_email: "svc@demo.iam.gserviceaccount.com",
          private_key: kp.privateKeyPem,
        },
        scope: "https://www.googleapis.com/auth/cloud-platform",
        timeoutMs: 15,
        fetch: slowFetch,
      });
      expect.unreachable("should have timed out");
    } catch (err) {
      expect(err).toBeInstanceOf(GoogleAuthError);
      expect((err as GoogleAuthError).code).toBe("TIMEOUT");
    }
  });
});
