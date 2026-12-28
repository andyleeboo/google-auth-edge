import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { clearDefaultCaches, createGoogleAuthClient } from "../src/index.js";
import { generateTestKeyPair, jsonResponse, signTestJwt, type TestKeyPair } from "./helpers.js";

describe("createGoogleAuthClient", () => {
  let kp: TestKeyPair;

  beforeAll(async () => {
    kp = await generateTestKeyPair("client-kid-1");
  });

  beforeEach(() => {
    clearDefaultCaches();
  });

  it("injects Bearer token, retries once on 401, and avoids mutating caller headers", async () => {
    let tokenCount = 0;
    let apiCount = 0;
    const mockFetch = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url.includes("oauth2.googleapis.com/token")) {
        tokenCount += 1;
        return jsonResponse({
          access_token: `tok-${tokenCount}`,
          expires_in: 3600,
          token_type: "Bearer",
        });
      }
      apiCount += 1;
      const auth = new Headers(init?.headers).get("Authorization");
      if (auth === "Bearer tok-1") {
        return new Response("unauthorized", { status: 401 });
      }
      return jsonResponse({ ok: true, auth });
    });

    const client = createGoogleAuthClient({
      credentials: {
        client_email: "svc@demo.iam.gserviceaccount.com",
        private_key: kp.privateKeyPem,
      },
      scope: "https://www.googleapis.com/auth/androidpublisher",
      fetch: mockFetch,
    });

    const callerHeaders = new Headers({ "x-custom": "1" });
    const res = await client.fetch("https://androidpublisher.googleapis.com/test", {
      headers: callerHeaders,
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, auth: "Bearer tok-2" });
    expect(tokenCount).toBe(2);
    expect(apiCount).toBe(2);
    expect(callerHeaders.has("Authorization")).toBe(false);
  });

  it("does not loop infinitely on persistent 401 and skips retry for ReadableStream", async () => {
    let tokenCount = 0;
    let apiCount = 0;
    const mockFetch = vi.fn<typeof fetch>(async (input) => {
      if (String(input).includes("oauth2.googleapis.com/token")) {
        tokenCount += 1;
        return jsonResponse({
          access_token: `tok-${tokenCount}`,
          expires_in: 3600,
          token_type: "Bearer",
        });
      }
      apiCount += 1;
      return new Response("still unauthorized", { status: 401 });
    });

    const client = createGoogleAuthClient({
      credentials: {
        client_email: "svc@demo.iam.gserviceaccount.com",
        private_key: kp.privateKeyPem,
      },
      scope: "https://www.googleapis.com/auth/cloud-platform",
      fetch: mockFetch,
    });

    const res = await client.fetch("https://example.googleapis.com/fail");
    expect(res.status).toBe(401);
    expect(apiCount).toBe(2);
    expect(tokenCount).toBe(2);

    apiCount = 0;
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array([1, 2, 3]));
        controller.close();
      },
    });
    const streamRes = await client.fetch("https://example.googleapis.com/upload", {
      method: "POST",
      body: stream,
    });
    expect(streamRes.status).toBe(401);
    expect(apiCount).toBe(1);
  });

  it("supports ID token mode for Cloud Run via targetAudience", async () => {
    const idJwt = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      { exp: Math.floor(Date.now() / 1000) + 1800 },
      kp.privateKey,
    );
    const mockFetch = vi.fn<typeof fetch>(async (input, init) => {
      if (String(input).includes("oauth2.googleapis.com/token")) {
        return jsonResponse({ id_token: idJwt });
      }
      return jsonResponse({ auth: new Headers(init?.headers).get("Authorization") });
    });

    const client = createGoogleAuthClient({
      credentials: {
        client_email: "svc@demo.iam.gserviceaccount.com",
        private_key: kp.privateKeyPem,
      },
      targetAudience: "https://service.a.run.app",
      fetch: mockFetch,
    });

    const res = await client.fetch("https://service.a.run.app/hello");
    expect(await res.json()).toEqual({ auth: `Bearer ${idJwt}` });
  });

  it("preserves headers from a Request input when init.headers is omitted", async () => {
    const mockFetch = vi.fn<typeof fetch>(async (input, init) => {
      if (String(input).includes("oauth2.googleapis.com/token")) {
        return jsonResponse({
          access_token: "req-tok",
          expires_in: 3600,
          token_type: "Bearer",
        });
      }
      const h = new Headers(init?.headers);
      return jsonResponse({
        xReq: h.get("x-req"),
        auth: h.get("Authorization"),
      });
    });

    const client = createGoogleAuthClient({
      credentials: {
        client_email: "svc@demo.iam.gserviceaccount.com",
        private_key: kp.privateKeyPem,
      },
      scope: "https://www.googleapis.com/auth/cloud-platform",
      fetch: mockFetch,
    });

    const req = new Request("https://example.googleapis.com/items", {
      headers: { "x-req": "ok" },
    });
    const res = await client.fetch(req);
    expect(await res.json()).toEqual({
      xReq: "ok",
      auth: "Bearer req-tok",
    });
  });
});
