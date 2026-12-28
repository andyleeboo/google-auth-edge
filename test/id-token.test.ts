import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { clearDefaultCaches, getIdToken, GoogleAuthError } from "../src/index.js";
import {
  generateTestKeyPair,
  jsonResponse,
  signTestJwt,
  type TestKeyPair,
  verifyTestAssertion,
} from "./helpers.js";

describe("getIdToken", () => {
  let kp: TestKeyPair;

  beforeAll(async () => {
    kp = await generateTestKeyPair("id-kid-1");
  });

  beforeEach(() => {
    clearDefaultCaches();
  });

  it("exchanges assertion with target_audience and caches using JWT exp", async () => {
    const exp = Math.floor(Date.now() / 1000) + 1800;
    const returnedJwt = await signTestJwt(
      { alg: "RS256", typ: "JWT", kid: kp.kid },
      { iss: "https://accounts.google.com", exp },
      kp.privateKey,
    );

    let capturedAssertion = "";
    const mockFetch = vi.fn<typeof fetch>(async (_url, init) => {
      const params = new URLSearchParams(String(init?.body ?? ""));
      capturedAssertion = params.get("assertion") ?? "";
      return jsonResponse({ id_token: returnedJwt });
    });

    const opts = {
      credentials: {
        client_email: "invoker@demo.iam.gserviceaccount.com",
        private_key: kp.privateKeyPem,
        private_key_id: kp.kid,
      },
      targetAudience: "https://my-service.a.run.app",
      includeEmail: true,
      fetch: mockFetch,
    };

    const first = await getIdToken(opts);
    const second = await getIdToken(opts);
    expect(first.idToken).toBe(returnedJwt);
    expect(first.expiresAt).toBe(exp);
    expect(second.idToken).toBe(returnedJwt);
    expect(mockFetch).toHaveBeenCalledTimes(1);

    const decoded = await verifyTestAssertion(capturedAssertion, kp.publicKey);
    expect(decoded.payload["target_audience"]).toBe("https://my-service.a.run.app");
    expect(decoded.payload["include_email"]).toBe(true);
  });

  it("rejects empty targetAudience and missing id_token in response", async () => {
    await expect(
      getIdToken({
        credentials: {
          client_email: "invoker@demo.iam.gserviceaccount.com",
          private_key: kp.privateKeyPem,
        },
        targetAudience: "   ",
      }),
    ).rejects.toBeInstanceOf(GoogleAuthError);

    const mockFetch = vi.fn<typeof fetch>(async () => jsonResponse({}));
    await expect(
      getIdToken({
        credentials: {
          client_email: "invoker@demo.iam.gserviceaccount.com",
          private_key: kp.privateKeyPem,
        },
        targetAudience: "https://my-service.a.run.app",
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({ code: "TOKEN_EXCHANGE_FAILED" });
  });
});
