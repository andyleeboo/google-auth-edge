import { describe, expect, it } from "vitest";
import { DEFAULT_TOKEN_URI, parseServiceAccount } from "../src/credentials.js";
import { GoogleAuthError } from "../src/errors.js";

const SAMPLE_KEY =
  "-----BEGIN PRIVATE KEY-----\\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7\\n-----END PRIVATE KEY-----";

describe("parseServiceAccount", () => {
  it("parses JSON string and normalizes escaped newlines", () => {
    const json = JSON.stringify({
      client_email: "svc@example.iam.gserviceaccount.com",
      private_key: SAMPLE_KEY,
      private_key_id: "kid-1",
      project_id: "demo-proj",
    });
    const parsed = parseServiceAccount(json);
    expect(parsed.clientEmail).toBe("svc@example.iam.gserviceaccount.com");
    expect(parsed.privateKey).toContain("\n");
    expect(parsed.privateKey).not.toContain("\\n");
    expect(parsed.privateKeyId).toBe("kid-1");
    expect(parsed.projectId).toBe("demo-proj");
    expect(parsed.tokenUri).toBe(DEFAULT_TOKEN_URI);
  });

  it("respects override tokenUri over credential token_uri", () => {
    const parsed = parseServiceAccount(
      {
        client_email: "svc@example.iam.gserviceaccount.com",
        private_key: SAMPLE_KEY,
        token_uri: "https://old.example/token",
      },
      "https://override.example/token",
    );
    expect(parsed.tokenUri).toBe("https://override.example/token");
  });

  it("gives an actionable error for PKCS#1 private keys", () => {
    expect(() =>
      parseServiceAccount({
        client_email: "svc@example.iam.gserviceaccount.com",
        private_key:
          "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
      }),
    ).toThrow(/openssl pkcs8/i);
  });

  it("rejects empty strings, bad JSON, and missing fields", () => {
    for (const bad of [
      "",
      "{oops",
      "[]",
      { client_email: "", private_key: SAMPLE_KEY },
      { client_email: "svc@example.com", private_key: "" },
    ]) {
      try {
        parseServiceAccount(bad as never);
        expect.unreachable("should have thrown");
      } catch (err) {
        expect(err).toBeInstanceOf(GoogleAuthError);
        expect((err as GoogleAuthError).code).toBe("INVALID_CREDENTIALS");
      }
    }
  });

  it("enforces HTTPS tokenUri except on loopback hosts", () => {
    try {
      parseServiceAccount(
        {
          client_email: "svc@example.iam.gserviceaccount.com",
          private_key: SAMPLE_KEY,
        },
        "http://evil.example/token",
      );
      expect.unreachable("should have rejected http tokenUri");
    } catch (err) {
      expect(err).toBeInstanceOf(GoogleAuthError);
      expect((err as GoogleAuthError).code).toBe("INVALID_CREDENTIALS");
    }

    const local = parseServiceAccount(
      {
        client_email: "svc@example.iam.gserviceaccount.com",
        private_key: SAMPLE_KEY,
      },
      "http://127.0.0.1:9099/token",
    );
    expect(local.tokenUri).toBe("http://127.0.0.1:9099/token");
  });
});
