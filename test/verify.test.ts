import { beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { encodeJsonBase64Url } from "../src/base64url.js";
import {
  clearJwksCache,
  GoogleAuthError,
  verifyFirebaseIdToken,
  verifyFirebaseSessionCookie,
  verifyGoogleIdToken,
} from "../src/index.js";
import {
  generateTestKeyPair,
  jsonResponse,
  signTestJwt,
  type TestKeyPair,
  wrapSpkiAsSelfSignedX509Pem,
} from "./helpers.js";

const NOW = 1_760_000_000;

describe("verifyGoogleIdToken", () => {
  let kp1: TestKeyPair;
  let kp2: TestKeyPair;

  beforeAll(async () => {
    kp1 = await generateTestKeyPair("g-key-1");
    kp2 = await generateTestKeyPair("g-key-2");
  });

  beforeEach(() => {
    clearJwksCache();
  });

  it("verifies a valid Google ID token and enforces optional claims", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () =>
      jsonResponse(
        { keys: [kp1.publicJwk] },
        { headers: { "cache-control": "public, max-age=3600" } },
      ),
    );

    const token = await signTestJwt(
      { alg: "RS256", typ: "JWT", kid: kp1.kid },
      {
        iss: "https://accounts.google.com",
        aud: "client-id.apps.googleusercontent.com",
        sub: "10987654321",
        email: "alice@example.com",
        email_verified: true,
        hd: "example.com",
        nonce: "n-123",
        iat: NOW - 30,
        exp: NOW + 300,
      },
      kp1.privateKey,
    );

    const payload = await verifyGoogleIdToken(token, {
      audience: ["other-aud", "client-id.apps.googleusercontent.com"],
      hostedDomain: "example.com",
      nonce: "n-123",
      requireEmailVerified: true,
      nowSeconds: NOW,
      fetch: mockFetch,
    });
    expect(payload.sub).toBe("10987654321");
    expect(payload.email).toBe("alice@example.com");

    // Second verify hits JWKS cache.
    await verifyGoogleIdToken(token, {
      audience: "client-id.apps.googleusercontent.com",
      nowSeconds: NOW,
      fetch: mockFetch,
    });
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it("rejects tampered tokens, bad algs, wrong claims, and expired tokens", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () =>
      jsonResponse({ keys: [kp1.publicJwk] }),
    );

    const valid = await signTestJwt(
      { alg: "RS256", kid: kp1.kid },
      {
        iss: "accounts.google.com",
        aud: "aud-1",
        sub: "user-1",
        iat: NOW - 10,
        exp: NOW + 60,
        email_verified: false,
        hd: "other.com",
        nonce: "wrong",
      },
      kp1.privateKey,
    );

    const parts = valid.split(".");
    const tampered = `${parts[0]}.${encodeJsonBase64Url({
      iss: "accounts.google.com",
      aud: "aud-1",
      sub: "admin",
      iat: NOW - 10,
      exp: NOW + 60,
    })}.${parts[2]}`;

    await expect(
      verifyGoogleIdToken(tampered, {
        audience: "aud-1",
        nowSeconds: NOW,
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({ code: "INVALID_TOKEN" });

    const algNone = `${encodeJsonBase64Url({ alg: "none", kid: kp1.kid })}.${encodeJsonBase64Url({
      iss: "accounts.google.com",
      aud: "aud-1",
      sub: "u",
      iat: NOW,
      exp: NOW + 60,
    })}.`;

    await expect(
      verifyGoogleIdToken(algNone, {
        audience: "aud-1",
        nowSeconds: NOW,
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({ code: "INVALID_TOKEN" });

    const expired = await signTestJwt(
      { alg: "RS256", kid: kp1.kid },
      { iss: "accounts.google.com", aud: "aud-1", sub: "u", iat: NOW - 200, exp: NOW - 10 },
      kp1.privateKey,
    );
    await expect(
      verifyGoogleIdToken(expired, {
        audience: "aud-1",
        nowSeconds: NOW,
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({ code: "TOKEN_EXPIRED" });

    const futureNbf = await signTestJwt(
      { alg: "RS256", kid: kp1.kid },
      {
        iss: "accounts.google.com",
        aud: "aud-1",
        sub: "u",
        iat: NOW - 10,
        nbf: NOW + 30,
        exp: NOW + 120,
      },
      kp1.privateKey,
    );
    await expect(
      verifyGoogleIdToken(futureNbf, {
        audience: "aud-1",
        nowSeconds: NOW,
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({ code: "TOKEN_NOT_YET_VALID" });

    await expect(
      verifyGoogleIdToken(valid, {
        audience: "different-aud",
        nowSeconds: NOW,
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({ code: "INVALID_AUDIENCE" });

    await expect(
      verifyGoogleIdToken(valid, {
        audience: "aud-1",
        hostedDomain: "example.com",
        nowSeconds: NOW,
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({ code: "INVALID_CLAIM" });

    await expect(
      verifyGoogleIdToken(valid, {
        audience: "aud-1",
        nonce: "expected",
        nowSeconds: NOW,
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({ code: "INVALID_CLAIM" });

    await expect(
      verifyGoogleIdToken(valid, {
        audience: "aud-1",
        requireEmailVerified: true,
        nowSeconds: NOW,
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({ code: "INVALID_CLAIM" });
  });

  it("refreshes JWKS on key rotation after cooldown, blocks rapid unknown-kid spam", async () => {
    let serveRotated = false;
    const mockFetch = vi.fn<typeof fetch>(async () =>
      jsonResponse(
        { keys: serveRotated ? [kp2.publicJwk] : [kp1.publicJwk] },
        { headers: { "cache-control": "public, max-age=3600" } },
      ),
    );

    const token1 = await signTestJwt(
      { alg: "RS256", kid: kp1.kid },
      { iss: "accounts.google.com", aud: "a", sub: "u", iat: NOW, exp: NOW + 600 },
      kp1.privateKey,
    );
    const token2 = await signTestJwt(
      { alg: "RS256", kid: kp2.kid },
      { iss: "accounts.google.com", aud: "a", sub: "u", iat: NOW, exp: NOW + 600 },
      kp2.privateKey,
    );

    await verifyGoogleIdToken(token1, { audience: "a", nowSeconds: NOW, fetch: mockFetch });
    expect(mockFetch).toHaveBeenCalledTimes(1);

    // Within 10s cooldown: unknown kid must NOT trigger refetch.
    await expect(
      verifyGoogleIdToken(token2, { audience: "a", nowSeconds: NOW + 3, fetch: mockFetch }),
    ).rejects.toMatchObject({ code: "KEY_NOT_FOUND" });
    expect(mockFetch).toHaveBeenCalledTimes(1);

    // After 10s cooldown: rotates and succeeds.
    serveRotated = true;
    const rotated = await verifyGoogleIdToken(token2, {
      audience: "a",
      nowSeconds: NOW + 15,
      fetch: mockFetch,
    });
    expect(rotated.sub).toBe("u");
    expect(mockFetch).toHaveBeenCalledTimes(2);
  });
});

describe("verifyFirebaseIdToken", () => {
  let kp: TestKeyPair;

  beforeAll(async () => {
    kp = await generateTestKeyPair("fb-key-1");
  });

  beforeEach(() => {
    clearJwksCache();
  });

  it("verifies a valid Firebase ID token and populates uid", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () =>
      jsonResponse({ keys: [kp.publicJwk] }),
    );
    const token = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      {
        iss: "https://securetoken.google.com/my-fb-app",
        aud: "my-fb-app",
        sub: "firebase-uid-42",
        auth_time: NOW - 100,
        iat: NOW - 50,
        exp: NOW + 300,
        email: "bob@example.com",
      },
      kp.privateKey,
    );

    const payload = await verifyFirebaseIdToken(token, {
      projectId: "my-fb-app",
      nowSeconds: NOW,
      fetch: mockFetch,
    });
    expect(payload.uid).toBe("firebase-uid-42");
    expect(payload.sub).toBe("firebase-uid-42");
  });

  it("rejects wrong issuer, bad sub, future auth_time, and emulator tokens by default", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () =>
      jsonResponse({ keys: [kp.publicJwk] }),
    );

    const badIss = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      {
        iss: "https://securetoken.google.com/other-app",
        aud: "my-fb-app",
        sub: "u1",
        auth_time: NOW - 10,
        iat: NOW - 10,
        exp: NOW + 60,
      },
      kp.privateKey,
    );
    await expect(
      verifyFirebaseIdToken(badIss, { projectId: "my-fb-app", nowSeconds: NOW, fetch: mockFetch }),
    ).rejects.toMatchObject({ code: "INVALID_ISSUER" });

    const futureAuth = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      {
        iss: "https://securetoken.google.com/my-fb-app",
        aud: "my-fb-app",
        sub: "u1",
        auth_time: NOW + 60,
        iat: NOW - 10,
        exp: NOW + 120,
      },
      kp.privateKey,
    );
    await expect(
      verifyFirebaseIdToken(futureAuth, { projectId: "my-fb-app", nowSeconds: NOW, fetch: mockFetch }),
    ).rejects.toMatchObject({ code: "TOKEN_NOT_YET_VALID" });

    const longSub = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      {
        iss: "https://securetoken.google.com/my-fb-app",
        aud: "my-fb-app",
        sub: "x".repeat(129),
        auth_time: NOW - 10,
        iat: NOW - 10,
        exp: NOW + 60,
      },
      kp.privateKey,
    );
    await expect(
      verifyFirebaseIdToken(longSub, { projectId: "my-fb-app", nowSeconds: NOW, fetch: mockFetch }),
    ).rejects.toMatchObject({ code: "INVALID_CLAIM" });

    const emulatorToken = `${encodeJsonBase64Url({ alg: "none" })}.${encodeJsonBase64Url({
      iss: "https://securetoken.google.com/my-fb-app",
      aud: "my-fb-app",
      sub: "emu-user-1",
      auth_time: NOW - 5,
      iat: NOW - 5,
      exp: NOW + 60,
    })}.`;

    await expect(
      verifyFirebaseIdToken(emulatorToken, { projectId: "my-fb-app", nowSeconds: NOW }),
    ).rejects.toBeInstanceOf(GoogleAuthError);

    const allowed = await verifyFirebaseIdToken(emulatorToken, {
      projectId: "my-fb-app",
      allowUnsignedEmulatorTokens: true,
      nowSeconds: NOW,
    });
    expect(allowed.uid).toBe("emu-user-1");
  });

  it("supports multiple project IDs and binds iss strictly to the matched aud", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () =>
      jsonResponse({ keys: [kp.publicJwk] }),
    );
    const allowedProjects = ["proj-a", "proj-b"] as const;

    const tokenA = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      {
        iss: "https://securetoken.google.com/proj-a",
        aud: "proj-a",
        sub: "user-a",
        auth_time: NOW - 10,
        iat: NOW - 10,
        exp: NOW + 60,
      },
      kp.privateKey,
    );
    const tokenB = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      {
        iss: "https://securetoken.google.com/proj-b",
        aud: "proj-b",
        sub: "user-b",
        auth_time: NOW - 10,
        iat: NOW - 10,
        exp: NOW + 60,
      },
      kp.privateKey,
    );
    const tokenC = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      {
        iss: "https://securetoken.google.com/proj-c",
        aud: "proj-c",
        sub: "user-c",
        auth_time: NOW - 10,
        iat: NOW - 10,
        exp: NOW + 60,
      },
      kp.privateKey,
    );
    const mixedToken = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      {
        iss: "https://securetoken.google.com/proj-a",
        aud: "proj-b",
        sub: "user-mixed",
        auth_time: NOW - 10,
        iat: NOW - 10,
        exp: NOW + 60,
      },
      kp.privateKey,
    );

    expect(
      (await verifyFirebaseIdToken(tokenA, { projectId: allowedProjects, nowSeconds: NOW, fetch: mockFetch })).uid,
    ).toBe("user-a");
    expect(
      (await verifyFirebaseIdToken(tokenB, { projectId: allowedProjects, nowSeconds: NOW, fetch: mockFetch })).uid,
    ).toBe("user-b");
    await expect(
      verifyFirebaseIdToken(tokenC, { projectId: allowedProjects, nowSeconds: NOW, fetch: mockFetch }),
    ).rejects.toMatchObject({ code: "INVALID_AUDIENCE" });
    await expect(
      verifyFirebaseIdToken(mixedToken, { projectId: allowedProjects, nowSeconds: NOW, fetch: mockFetch }),
    ).rejects.toMatchObject({ code: "INVALID_ISSUER" });
    await expect(
      verifyFirebaseIdToken(tokenA, { projectId: [], nowSeconds: NOW, fetch: mockFetch }),
    ).rejects.toMatchObject({ code: "INVALID_AUDIENCE" });
  });

  it("rejects insecure non-localhost jwksUri before fetching", async () => {
    const token = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      { iss: "accounts.google.com", aud: "a", sub: "u", iat: NOW, exp: NOW + 60 },
      kp.privateKey,
    );
    const mockFetch = vi.fn<typeof fetch>();
    await expect(
      verifyGoogleIdToken(token, {
        audience: "a",
        jwksUri: "http://evil.example/jwks",
        nowSeconds: NOW,
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({ code: "JWKS_FETCH_FAILED" });
    expect(mockFetch).not.toHaveBeenCalled();
  });
});

describe("verifyFirebaseSessionCookie", () => {
  let kp: TestKeyPair;
  let certPem: string;

  beforeAll(async () => {
    kp = await generateTestKeyPair("sc-key-1");
    certPem = await wrapSpkiAsSelfSignedX509Pem(kp.publicKey);
  });

  beforeEach(() => {
    clearJwksCache();
  });

  it("verifies a valid Firebase session cookie using an X.509 cert map and caches certs", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () =>
      jsonResponse(
        { [kp.kid]: certPem },
        { headers: { "cache-control": "public, max-age=86400" } },
      ),
    );
    const cookie = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      {
        iss: "https://session.firebase.google.com/my-fb-app",
        aud: "my-fb-app",
        sub: "cookie-uid-9",
        auth_time: NOW - 100,
        iat: NOW - 50,
        exp: NOW + 3600,
      },
      kp.privateKey,
    );

    const payload = await verifyFirebaseSessionCookie(cookie, {
      projectId: "my-fb-app",
      nowSeconds: NOW,
      fetch: mockFetch,
    });
    expect(payload.uid).toBe("cookie-uid-9");

    await verifyFirebaseSessionCookie(cookie, {
      projectId: "my-fb-app",
      nowSeconds: NOW + 10,
      fetch: mockFetch,
    });
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it("rejects Firebase ID token issuer (prevents token-type confusion)", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () =>
      jsonResponse({ [kp.kid]: certPem }),
    );
    const idToken = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      {
        iss: "https://securetoken.google.com/my-fb-app",
        aud: "my-fb-app",
        sub: "u1",
        auth_time: NOW - 10,
        iat: NOW - 10,
        exp: NOW + 60,
      },
      kp.privateKey,
    );

    await expect(
      verifyFirebaseSessionCookie(idToken, {
        projectId: "my-fb-app",
        nowSeconds: NOW,
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({ code: "INVALID_ISSUER" });
  });

  it("supports multi-project allowlists and rejects expired or unsigned emulator cookies", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () =>
      jsonResponse({ [kp.kid]: certPem }),
    );
    const cookieB = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      {
        iss: "https://session.firebase.google.com/proj-b",
        aud: "proj-b",
        sub: "uid-b",
        auth_time: NOW - 10,
        iat: NOW - 10,
        exp: NOW + 60,
      },
      kp.privateKey,
    );
    const mixedCookie = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      {
        iss: "https://session.firebase.google.com/proj-a",
        aud: "proj-b",
        sub: "uid-mixed",
        auth_time: NOW - 10,
        iat: NOW - 10,
        exp: NOW + 60,
      },
      kp.privateKey,
    );
    const expiredCookie = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      {
        iss: "https://session.firebase.google.com/proj-b",
        aud: "proj-b",
        sub: "uid-exp",
        auth_time: NOW - 200,
        iat: NOW - 200,
        exp: NOW - 10,
      },
      kp.privateKey,
    );
    const emulatorCookie = `${encodeJsonBase64Url({ alg: "none" })}.${encodeJsonBase64Url({
      iss: "https://session.firebase.google.com/proj-a",
      aud: "proj-a",
      sub: "emu-cookie-1",
      auth_time: NOW - 5,
      iat: NOW - 5,
      exp: NOW + 60,
    })}.`;

    expect(
      (await verifyFirebaseSessionCookie(cookieB, {
        projectId: ["proj-a", "proj-b"],
        nowSeconds: NOW,
        fetch: mockFetch,
      })).uid,
    ).toBe("uid-b");
    await expect(
      verifyFirebaseSessionCookie(mixedCookie, {
        projectId: ["proj-a", "proj-b"],
        nowSeconds: NOW,
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({ code: "INVALID_ISSUER" });
    await expect(
      verifyFirebaseSessionCookie(expiredCookie, {
        projectId: "proj-b",
        nowSeconds: NOW,
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({ code: "TOKEN_EXPIRED" });
    await expect(
      verifyFirebaseSessionCookie(emulatorCookie, {
        projectId: "proj-a",
        nowSeconds: NOW,
      }),
    ).rejects.toBeInstanceOf(GoogleAuthError);
    expect(
      (await verifyFirebaseSessionCookie(emulatorCookie, {
        projectId: "proj-a",
        allowUnsignedEmulatorTokens: true,
        nowSeconds: NOW,
      })).uid,
    ).toBe("emu-cookie-1");
  });

  it("rejects JSON cert responses with neither keys array nor X.509 PEM certificates", async () => {
    const mockFetch = vi.fn<typeof fetch>(async () =>
      jsonResponse({ foo: "bar" }),
    );
    const cookie = await signTestJwt(
      { alg: "RS256", kid: kp.kid },
      {
        iss: "https://session.firebase.google.com/my-fb-app",
        aud: "my-fb-app",
        sub: "u1",
        auth_time: NOW - 10,
        iat: NOW - 10,
        exp: NOW + 60,
      },
      kp.privateKey,
    );
    await expect(
      verifyFirebaseSessionCookie(cookie, {
        projectId: "my-fb-app",
        nowSeconds: NOW,
        fetch: mockFetch,
      }),
    ).rejects.toMatchObject({ code: "JWKS_FETCH_FAILED" });
  });
});
