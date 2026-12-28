import { GoogleAuthError } from "./errors.js";
import { assertSecureUrl } from "./http.js";
import type { ServiceAccountCredentials } from "./types.js";

export const DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token";

export interface NormalizedCredentials {
  clientEmail: string;
  privateKey: string;
  privateKeyId?: string;
  projectId?: string;
  tokenUri: string;
}

export function parseServiceAccount(
  input: ServiceAccountCredentials | string,
  overrideTokenUri?: string,
): NormalizedCredentials {
  let raw: unknown = input;
  if (typeof input === "string") {
    const trimmed = input.trim();
    if (!trimmed) {
      throw new GoogleAuthError(
        "INVALID_CREDENTIALS",
        "Service account credentials string is empty",
      );
    }
    try {
      raw = JSON.parse(trimmed);
    } catch (cause) {
      throw new GoogleAuthError(
        "INVALID_CREDENTIALS",
        "Service account credentials string is not valid JSON",
        { cause },
      );
    }
  }

  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new GoogleAuthError(
      "INVALID_CREDENTIALS",
      "Service account credentials must be a JSON object",
    );
  }

  const obj = raw as Record<string, unknown>;
  const clientEmail =
    typeof obj["client_email"] === "string" ? obj["client_email"].trim() : "";
  const rawPrivateKey =
    typeof obj["private_key"] === "string" ? obj["private_key"] : "";

  if (!clientEmail) {
    throw new GoogleAuthError(
      "INVALID_CREDENTIALS",
      "Service account credentials missing non-empty client_email",
    );
  }

  const privateKey = rawPrivateKey
    .replace(/\\r\\n/g, "\n")
    .replace(/\\n/g, "\n")
    .replace(/\r\n/g, "\n")
    .trim();

  if (!privateKey) {
    throw new GoogleAuthError(
      "INVALID_CREDENTIALS",
      "Service account credentials missing non-empty private_key",
    );
  }

  if (privateKey.includes("BEGIN RSA PRIVATE KEY")) {
    throw new GoogleAuthError(
      "INVALID_CREDENTIALS",
      "PKCS#1 private keys (BEGIN RSA PRIVATE KEY) are not supported by Web Crypto; convert to PKCS#8 (BEGIN PRIVATE KEY) using: openssl pkcs8 -topk8 -nocrypt -in key.pem -out key-pkcs8.pem",
    );
  }

  if (!privateKey.includes("BEGIN PRIVATE KEY")) {
    throw new GoogleAuthError(
      "INVALID_CREDENTIALS",
      "Service account private_key must be a PEM-encoded PKCS#8 key (BEGIN PRIVATE KEY)",
    );
  }

  const rawTokenUri =
    overrideTokenUri?.trim() ||
    (typeof obj["token_uri"] === "string" && obj["token_uri"].trim()) ||
    DEFAULT_TOKEN_URI;
  const tokenUri = assertSecureUrl(
    rawTokenUri,
    "tokenUri",
    "INVALID_CREDENTIALS",
  );

  return {
    clientEmail,
    privateKey,
    privateKeyId:
      typeof obj["private_key_id"] === "string" && obj["private_key_id"].trim()
        ? obj["private_key_id"].trim()
        : undefined,
    projectId:
      typeof obj["project_id"] === "string" && obj["project_id"].trim()
        ? obj["project_id"].trim()
        : undefined,
    tokenUri,
  };
}
