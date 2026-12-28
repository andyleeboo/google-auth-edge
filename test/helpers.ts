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
