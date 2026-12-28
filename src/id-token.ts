import { decodeJsonBase64Url } from "./base64url.js";
import { defaultTokenCache, persistCacheEntry } from "./cache.js";
import { sha256Hex, signRs256Jwt } from "./crypto.js";
import { parseServiceAccount } from "./credentials.js";
import { GoogleAuthError } from "./errors.js";
import { DEFAULT_TIMEOUT_MS, fetchWithTimeout } from "./http.js";
import type { GetIdTokenOptions, IdTokenResult } from "./types.js";

const DEFAULT_REFRESH_BUFFER_SECONDS = 60;
const GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const inFlightIdTokens = new Map<string, Promise<IdTokenResult>>();

interface CachedIdToken {
  idToken: string;
  expiresAt: number;
}

function extractJwtExp(jwt: string, fallbackExp: number): number {
  const parts = jwt.split(".");
  if (parts.length !== 3 || !parts[1]) {
    return fallbackExp;
  }
  try {
    const payload = decodeJsonBase64Url<{ exp?: unknown }>(parts[1]);
    if (typeof payload.exp === "number" && Number.isFinite(payload.exp)) {
      return payload.exp;
    }
    return fallbackExp;
  } catch {
    return fallbackExp;
  }
}

function parseCachedIdToken(raw: string): CachedIdToken | null {
  try {
    const parsed = JSON.parse(raw) as Partial<CachedIdToken>;
    if (
      typeof parsed.idToken === "string" &&
      typeof parsed.expiresAt === "number" &&
      Number.isFinite(parsed.expiresAt)
    ) {
      return { idToken: parsed.idToken, expiresAt: parsed.expiresAt };
    }
    return null;
  } catch {
    return null;
  }
}

export async function getIdToken(
  options: GetIdTokenOptions,
): Promise<IdTokenResult> {
  const creds = parseServiceAccount(options.credentials, options.tokenUri);
  const targetAudience = options.targetAudience.trim();
  if (!targetAudience) {
    throw new GoogleAuthError(
      "INVALID_CREDENTIALS",
      "targetAudience must be a non-empty string",
    );
  }

  const refreshBufferSeconds =
    options.refreshBufferSeconds ?? DEFAULT_REFRESH_BUFFER_SECONDS;
  const cache = options.cache === false ? null : (options.cache ?? defaultTokenCache);
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const includeEmail = Boolean(options.includeEmail);

  const cacheKey = `id:${await sha256Hex(
    `${creds.clientEmail}\n${creds.tokenUri}\n${targetAudience}\n${includeEmail ? "1" : "0"}`,
  )}`;

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (cache && !options.forceRefresh) {
    const cachedRaw = await cache.get(cacheKey);
    if (cachedRaw) {
      const cached = parseCachedIdToken(cachedRaw);
      if (cached && cached.expiresAt - nowSeconds > refreshBufferSeconds) {
        return {
          idToken: cached.idToken,
          expiresAt: cached.expiresAt,
          expiresIn: Math.max(0, cached.expiresAt - nowSeconds),
        };
      }
    }
  }

  if (!options.forceRefresh) {
    const existing = inFlightIdTokens.get(cacheKey);
    if (existing) {
      return existing;
    }
  }

  const exchange = (async (): Promise<IdTokenResult> => {
    const iat = Math.floor(Date.now() / 1000);
    const header: Record<string, unknown> = { alg: "RS256", typ: "JWT" };
    if (creds.privateKeyId) {
      header["kid"] = creds.privateKeyId;
    }

    const payload: Record<string, unknown> = {
      iss: creds.clientEmail,
      aud: creds.tokenUri,
      target_audience: targetAudience,
      iat,
      exp: iat + 3600,
    };
    if (includeEmail) {
      payload["include_email"] = true;
    }

    const assertion = await signRs256Jwt(header, payload, creds.privateKey);
    const body = new URLSearchParams({
      grant_type: GRANT_TYPE,
      assertion,
    });

    const response = await fetchWithTimeout(
      fetchImpl,
      creds.tokenUri,
      {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
        },
        body: body.toString(),
      },
      timeoutMs,
    );

    if (!response.ok) {
      const detail = await response.text().catch(() => "");
      throw new GoogleAuthError(
        "TOKEN_EXCHANGE_FAILED",
        `Google ID token exchange failed (HTTP ${response.status})${detail ? `: ${detail.slice(0, 300)}` : ""}`,
        { status: response.status },
      );
    }

    let data: Record<string, unknown>;
    try {
      data = (await response.json()) as Record<string, unknown>;
    } catch (cause) {
      throw new GoogleAuthError(
        "TOKEN_EXCHANGE_FAILED",
        "Google ID token response is not valid JSON",
        { cause },
      );
    }

    const idToken = typeof data["id_token"] === "string" ? data["id_token"] : "";
    if (!idToken) {
      throw new GoogleAuthError(
        "TOKEN_EXCHANGE_FAILED",
        "Google ID token response missing id_token",
      );
    }

    const expiresAt = extractJwtExp(idToken, iat + 3600);
    const expiresIn = Math.max(0, expiresAt - iat);

    if (cache) {
      const serialized = JSON.stringify({ idToken, expiresAt });
      await persistCacheEntry(
        cache,
        cacheKey,
        serialized,
        expiresIn,
        options.ctx,
        options.waitUntil,
      );
    }

    return { idToken, expiresAt, expiresIn };
  })();

  if (!options.forceRefresh) {
    inFlightIdTokens.set(cacheKey, exchange);
    try {
      return await exchange;
    } finally {
      inFlightIdTokens.delete(cacheKey);
    }
  }

  return exchange;
}
