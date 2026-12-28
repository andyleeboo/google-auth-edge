import {
  base64UrlEncodeBytes,
  bytesToBase64,
  encodeJsonBase64Url,
  toArrayBuffer,
  utf8ToBytes,
} from "../src/base64url.js";

export interface TestKeyPair {
  kid: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  privateKeyPem: string;
  publicJwk: JsonWebKey & { kid: string };
}

function wrapPem(base64: string, label: string): string {
  const lines = base64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----`;
}

function derEncodeLength(len: number): Uint8Array {
  if (len < 0x80) return new Uint8Array([len]);
  const bytes: number[] = [];
  let remaining = len;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining >>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag: number, content: Uint8Array): Uint8Array {
  const lenBytes = derEncodeLength(content.length);
  const out = new Uint8Array(1 + lenBytes.length + content.length);
  out[0] = tag;
  out.set(lenBytes, 1);
  out.set(content, 1 + lenBytes.length);
  return out;
}

function derConcat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/**
 * Wraps an RSA public key's SPKI DER in a minimal RFC 5280 v3 X.509 Certificate
 * PEM so tests can verify X.509 cert parsing end-to-end with zero dependencies.
 */
export async function wrapSpkiAsSelfSignedX509Pem(publicKey: CryptoKey): Promise<string> {
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", publicKey));
  // [0] EXPLICIT INTEGER 2 (v3)
  const version = derTlv(0xa0, derTlv(0x02, new Uint8Array([0x02])));
  // serialNumber INTEGER 1
  const serial = derTlv(0x02, new Uint8Array([0x01]));
  // sha256WithRSAEncryption AlgorithmIdentifier (1.2.840.113549.1.1.11, NULL)
  const sigAlg = derTlv(
    0x30,
    derConcat(
      derTlv(0x06, new Uint8Array([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b])),
      derTlv(0x05, new Uint8Array([])),
    ),
  );
  // Minimal Name: SEQUENCE { SET { SEQUENCE { CN, UTF8String "test" } } }
  const name = derTlv(
    0x30,
    derTlv(
      0x31,
      derTlv(
        0x30,
        derConcat(
          derTlv(0x06, new Uint8Array([0x55, 0x04, 0x03])),
          derTlv(0x0c, utf8ToBytes("test")),
        ),
      ),
    ),
  );
  // Validity (UTCTime 2026-01-01 to 2030-01-01)
  const validity = derTlv(
    0x30,
    derConcat(
      derTlv(0x17, utf8ToBytes("260101000000Z")),
      derTlv(0x17, utf8ToBytes("300101000000Z")),
    ),
  );
  const tbs = derTlv(0x30, derConcat(version, serial, sigAlg, name, validity, name, spki));
  // Dummy BIT STRING signature (unused bits = 0)
  const sigBitString = derTlv(0x03, new Uint8Array([0x00, 0x01, 0x02, 0x03]));
  const certDer = derTlv(0x30, derConcat(tbs, sigAlg, sigBitString));
  return wrapPem(bytesToBase64(certDer), "CERTIFICATE");
}

export async function generateTestKeyPair(kid = "test-key-1"): Promise<TestKeyPair> {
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
  const privateKeyPem = wrapPem(bytesToBase64(pkcs8), "PRIVATE KEY");
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);

  return {
    kid,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    privateKeyPem,
    publicJwk: {
      ...jwk,
      kid,
      alg: "RS256",
      use: "sig",
    },
  };
}

export async function signTestJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
): Promise<string> {
  const signingInput = `${encodeJsonBase64Url(header)}.${encodeJsonBase64Url(payload)}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "RSASSA-PKCS1-v1_5" },
      privateKey,
      toArrayBuffer(utf8ToBytes(signingInput)),
    ),
  );
  return `${signingInput}.${base64UrlEncodeBytes(sig)}`;
}

export function jsonResponse(
  body: unknown,
  init: ResponseInit = {},
): Response {
  const headers = new Headers(init.headers);
  if (!headers.has("content-type")) {
    headers.set("content-type", "application/json");
  }
  return new Response(JSON.stringify(body), { ...init, headers });
}

export async function verifyTestAssertion(
  assertion: string,
  publicKey: CryptoKey,
): Promise<{ header: Record<string, unknown>; payload: Record<string, unknown> }> {
  const parts = assertion.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new Error("Malformed assertion JWT");
  }
  const signingInput = `${parts[0]}.${parts[1]}`;
  const padded =
    parts[2].replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (parts[2].length % 4)) % 4);
  const bin = atob(padded);
  const sig = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    sig[i] = bin.charCodeAt(i);
  }
  const ok = await crypto.subtle.verify(
    { name: "RSASSA-PKCS1-v1_5" },
    publicKey,
    toArrayBuffer(sig),
    toArrayBuffer(utf8ToBytes(signingInput)),
  );
  if (!ok) {
    throw new Error("Assertion signature invalid");
  }
  const decode = (seg: string): Record<string, unknown> => {
    const p =
      seg.replace(/-/g, "+").replace(/_/g, "/") +
      "=".repeat((4 - (seg.length % 4)) % 4);
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(p), (c) => c.charCodeAt(0)))) as Record<string, unknown>;
  };
  return {
    header: decode(parts[0]),
    payload: decode(parts[1]),
  };
}
