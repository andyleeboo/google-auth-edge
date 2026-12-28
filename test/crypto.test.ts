import { beforeAll, describe, expect, it } from "vitest";
import { encodeJsonBase64Url } from "../src/base64url.js";
import {
  clearPrivateKeyCache,
  importPkcs8PrivateKey,
  importRsaPublicJwk,
  importRsaPublicX509Cert,
  signRs256Jwt,
  verifyRs256Signature,
} from "../src/crypto.js";
import { GoogleAuthError } from "../src/errors.js";
import {
  generateTestKeyPair,
  type TestKeyPair,
  wrapSpkiAsSelfSignedX509Pem,
} from "./helpers.js";

describe("Web Crypto RS256 helpers", () => {
  let kp: TestKeyPair;

  beforeAll(async () => {
    clearPrivateKeyCache();
    kp = await generateTestKeyPair("crypto-kid-1");
  });

  it("round-trips signRs256Jwt -> importRsaPublicJwk -> verifyRs256Signature", async () => {
    const jwt = await signRs256Jwt(
      { alg: "RS256", typ: "JWT", kid: kp.kid },
      { iss: "svc@example.com", sub: "user@example.com", iat: 1000, exp: 4600 },
      kp.privateKeyPem,
    );
    const parts = jwt.split(".");
    expect(parts.length).toBe(3);

    const publicKey = await importRsaPublicJwk(kp.publicJwk);
    const ok = await verifyRs256Signature(
      `${parts[0]}.${parts[1]}`,
      parts[2] ?? "",
      publicKey,
    );
    expect(ok).toBe(true);
  });

  it("rejects tampered payload and tampered signature", async () => {
    const jwt = await signRs256Jwt(
      { alg: "RS256", kid: kp.kid },
      { role: "user" },
      kp.privateKeyPem,
    );
    const parts = jwt.split(".");
    const publicKey = await importRsaPublicJwk(kp.publicJwk);

    const tamperedPayload = `${parts[0]}.${encodeJsonBase64Url({ role: "admin" })}`;
    expect(
      await verifyRs256Signature(tamperedPayload, parts[2] ?? "", publicKey),
    ).toBe(false);

    const sig = parts[2] ?? "";
    const flipped = `${sig[0] === "A" ? "B" : "A"}${sig.slice(1)}`;
    expect(
      await verifyRs256Signature(`${parts[0]}.${parts[1]}`, flipped, publicKey),
    ).toBe(false);
  });

  it("throws INVALID_CREDENTIALS for malformed PKCS#8 PEM", async () => {
    await expect(importPkcs8PrivateKey("not-a-pem")).rejects.toMatchObject({
      name: "GoogleAuthError",
      code: "INVALID_CREDENTIALS",
    });

    await expect(
      importPkcs8PrivateKey(
        "-----BEGIN PRIVATE KEY-----\n\n-----END PRIVATE KEY-----",
      ),
    ).rejects.toBeInstanceOf(GoogleAuthError);
  });

  it("imports an RSA public key from an X.509 PEM certificate and verifies RS256", async () => {
    const certPem = await wrapSpkiAsSelfSignedX509Pem(kp.publicKey);
    const certKey = await importRsaPublicX509Cert(certPem);
    const jwt = await signRs256Jwt(
      { alg: "RS256", typ: "JWT", kid: kp.kid },
      { iss: "https://session.firebase.google.com/my-app", sub: "u1", iat: 1000, exp: 4600 },
      kp.privateKeyPem,
    );
    const parts = jwt.split(".");
    expect(await verifyRs256Signature(`${parts[0]}.${parts[1]}`, parts[2] ?? "", certKey)).toBe(true);
  });

  it("rejects malformed X.509 PEM and truncated DER certificates", async () => {
    await expect(importRsaPublicX509Cert("not-a-cert")).rejects.toMatchObject({
      code: "CRYPTO_ERROR",
    });
    await expect(
      importRsaPublicX509Cert("-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----"),
    ).rejects.toMatchObject({
      code: "CRYPTO_ERROR",
    });
    // Valid base64 for a truncated SEQUENCE (0x30 0x10 with only 2 bytes).
    await expect(
      importRsaPublicX509Cert("-----BEGIN CERTIFICATE-----\nMBAA\n-----END CERTIFICATE-----"),
    ).rejects.toMatchObject({
      code: "CRYPTO_ERROR",
    });
  });
});
