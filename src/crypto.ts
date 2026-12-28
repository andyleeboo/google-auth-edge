import {
  base64ToBytes,
  base64UrlDecodeBytes,
  base64UrlEncodeBytes,
  encodeJsonBase64Url,
  toArrayBuffer,
  utf8ToBytes,
} from "./base64url.js";
import { GoogleAuthError } from "./errors.js";

const RSA_RS256_PARAMS: RsaHashedImportParams = {
  name: "RSASSA-PKCS1-v1_5",
  hash: "SHA-256",
};

const MAX_KEY_CACHE_SIZE = 32;
const privateKeyCache = new Map<string, CryptoKey>();

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new GoogleAuthError(
      "CRYPTO_ERROR",
      "Web Crypto API (crypto.subtle) is not available in this runtime",
    );
  }
  return subtle;
}

export async function sha256Hex(input: string): Promise<string> {
  const subtle = getSubtle();
  const digest = await subtle.digest("SHA-256", toArrayBuffer(utf8ToBytes(input)));
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return hex;
}

function extractPkcs8Der(pem: string): Uint8Array {
  const beginMarker = "-----BEGIN PRIVATE KEY-----";
  const endMarker = "-----END PRIVATE KEY-----";
  const start = pem.indexOf(beginMarker);
  const end = pem.indexOf(endMarker);
  if (start === -1 || end === -1 || end <= start) {
    throw new GoogleAuthError(
      "INVALID_CREDENTIALS",
      "Invalid PKCS#8 private key PEM format",
    );
  }
  const body = pem.slice(start + beginMarker.length, end).replace(/\s+/g, "");
  if (!body) {
    throw new GoogleAuthError(
      "INVALID_CREDENTIALS",
      "PKCS#8 private key PEM body is empty",
    );
  }
  try {
    return base64ToBytes(body);
  } catch (cause) {
    throw new GoogleAuthError(
      "INVALID_CREDENTIALS",
      "PKCS#8 private key PEM body is not valid base64",
      { cause },
    );
  }
}

export async function importPkcs8PrivateKey(pem: string): Promise<CryptoKey> {
  const cacheKey = await sha256Hex(pem);
  const cached = privateKeyCache.get(cacheKey);
  if (cached) {
    return cached;
  }

  const subtle = getSubtle();
  const der = extractPkcs8Der(pem);
  let key: CryptoKey;
  try {
    key = await subtle.importKey(
      "pkcs8",
      toArrayBuffer(der),
      RSA_RS256_PARAMS,
      false,
      ["sign"],
    );
  } catch (cause) {
    throw new GoogleAuthError(
      "CRYPTO_ERROR",
      "Failed to import PKCS#8 RSA private key with Web Crypto",
      { cause },
    );
  }

  if (privateKeyCache.size >= MAX_KEY_CACHE_SIZE) {
    const oldestKey = privateKeyCache.keys().next().value;
    if (oldestKey !== undefined) {
      privateKeyCache.delete(oldestKey);
    }
  }
  privateKeyCache.set(cacheKey, key);
  return key;
}

export function clearPrivateKeyCache(): void {
  privateKeyCache.clear();
}

export async function signRs256Jwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKeyPem: string,
): Promise<string> {
  const subtle = getSubtle();
  const key = await importPkcs8PrivateKey(privateKeyPem);
  const encodedHeader = encodeJsonBase64Url(header);
  const encodedPayload = encodeJsonBase64Url(payload);
  const signingInput = `${encodedHeader}.${encodedPayload}`;

  let signature: ArrayBuffer;
  try {
    signature = await subtle.sign(
      { name: "RSASSA-PKCS1-v1_5" },
      key,
      toArrayBuffer(utf8ToBytes(signingInput)),
    );
  } catch (cause) {
    throw new GoogleAuthError("CRYPTO_ERROR", "Failed to sign RS256 JWT", {
      cause,
    });
  }

  return `${signingInput}.${base64UrlEncodeBytes(new Uint8Array(signature))}`;
}

export async function importRsaPublicJwk(jwk: JsonWebKey): Promise<CryptoKey> {
  const subtle = getSubtle();
  const cleanJwk: JsonWebKey = {
    kty: jwk.kty,
    n: jwk.n,
    e: jwk.e,
    alg: "RS256",
    ext: true,
    key_ops: ["verify"],
  };
  try {
    return await subtle.importKey("jwk", cleanJwk, RSA_RS256_PARAMS, false, [
      "verify",
    ]);
  } catch (cause) {
    throw new GoogleAuthError(
      "CRYPTO_ERROR",
      "Failed to import RSA public JWK with Web Crypto",
      { cause },
    );
  }
}

export async function verifyRs256Signature(
  signingInput: string,
  signatureB64Url: string,
  key: CryptoKey,
): Promise<boolean> {
  const subtle = getSubtle();
  const signatureBytes = base64UrlDecodeBytes(signatureB64Url);
  try {
    return await subtle.verify(
      { name: "RSASSA-PKCS1-v1_5" },
      key,
      toArrayBuffer(signatureBytes),
      toArrayBuffer(utf8ToBytes(signingInput)),
    );
  } catch {
    return false;
  }
}
