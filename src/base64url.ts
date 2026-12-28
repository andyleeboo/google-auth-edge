import { GoogleAuthError } from "./errors.js";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const CHUNK_SIZE = 0x8000;
const BASE64URL_RE = /^[A-Za-z0-9\-_]*$/;

export function utf8ToBytes(value: string): Uint8Array {
  return textEncoder.encode(value);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += CHUNK_SIZE) {
    const chunk = bytes.subarray(i, i + CHUNK_SIZE);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

export function base64ToBytes(input: string): Uint8Array {
  let binary: string;
  try {
    binary = atob(input);
  } catch (cause) {
    throw new GoogleAuthError("INVALID_TOKEN", "Invalid base64 encoding", {
      cause,
    });
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function base64UrlEncodeBytes(bytes: Uint8Array): string {
  return bytesToBase64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function base64UrlEncodeString(value: string): string {
  return base64UrlEncodeBytes(utf8ToBytes(value));
}

export function base64UrlDecodeBytes(input: string): Uint8Array {
  if (!BASE64URL_RE.test(input) || input.length % 4 === 1) {
    throw new GoogleAuthError("INVALID_TOKEN", "Invalid base64url encoding");
  }
  const padLen = (4 - (input.length % 4)) % 4;
  const padded =
    input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  return base64ToBytes(padded);
}

export function encodeJsonBase64Url(value: unknown): string {
  return base64UrlEncodeString(JSON.stringify(value));
}

export function decodeJsonBase64Url<T>(segment: string): T {
  const bytes = base64UrlDecodeBytes(segment);
  const json = bytesToUtf8(bytes);
  try {
    return JSON.parse(json) as T;
  } catch (cause) {
    throw new GoogleAuthError("INVALID_TOKEN", "JWT segment is not valid JSON", {
      cause,
    });
  }
}
