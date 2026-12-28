import { describe, expect, it } from "vitest";
import {
  base64UrlDecodeBytes,
  base64UrlEncodeBytes,
  base64UrlEncodeString,
  decodeJsonBase64Url,
  encodeJsonBase64Url,
} from "../src/base64url.js";
import { GoogleAuthError } from "../src/errors.js";

describe("base64url", () => {
  it("round-trips UTF-8 strings and JSON objects", () => {
    const encoded = base64UrlEncodeString("hello edge world! +/=");
    expect(encoded).not.toMatch(/[+/=]/);
    expect(decodeJsonBase64Url(encodeJsonBase64Url({ a: 1, b: "ok" }))).toEqual({
      a: 1,
      b: "ok",
    });
  });

  it("handles large byte arrays without stack overflow", () => {
    const large = new Uint8Array(100_000);
    for (let i = 0; i < large.length; i++) {
      large[i] = i % 256;
    }
    const encoded = base64UrlEncodeBytes(large);
    const decoded = base64UrlDecodeBytes(encoded);
    expect(decoded.length).toBe(large.length);
    expect(decoded[0]).toBe(0);
    expect(decoded[99_999]).toBe(99_999 % 256);
  });

  it("rejects invalid base64url strings and malformed JSON", () => {
    expect(() => base64UrlDecodeBytes("abc+def")).toThrow(GoogleAuthError);
    expect(() => base64UrlDecodeBytes("a")).toThrow(GoogleAuthError);
    expect(() =>
      decodeJsonBase64Url(base64UrlEncodeString("{not-json")),
    ).toThrow(GoogleAuthError);
  });
});
