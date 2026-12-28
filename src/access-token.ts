import { defaultTokenCache, persistCacheEntry } from "./cache.js";
import { sha256Hex, signRs256Jwt } from "./crypto.js";
import { parseServiceAccount } from "./credentials.js";
import { GoogleAuthError } from "./errors.js";
import { DEFAULT_TIMEOUT_MS, fetchWithTimeout } from "./http.js";
import type { AccessTokenResult, GetAccessTokenOptions } from "./types.js";

const DEFAULT_REFRESH_BUFFER_SECONDS = 60;
const GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const inFlightAccessTokens = new Map<string, Promise<AccessTokenResult>>();

interface CachedAccessToken {
  accessToken: string;
  tokenType: string;
  expiresAt: number;
}

function normalizeScope(scope: string | readonly string[]): string {
  const tokens = (typeof scope === "string" ? scope.split(/\s+/) : [...scope])
    .map((s) => s.trim())
    .filter(Boolean);
  if (tokens.length === 0) {
    throw new GoogleAuthError(
      "INVALID_CREDENTIALS",
      "At least one OAuth scope is required",
    );
  }
  return Array.from(new Set(tokens)).sort().join(" ");
}

function parseCachedAccessToken(raw: string): CachedAccessToken | null {
  try {
    const parsed = JSON.parse(raw) as Partial<CachedAccessToken>;
    if (
      typeof parsed.accessToken === "string" &&
      typeof parsed.tokenType === "string" &&
      typeof parsed.expiresAt === "number" &&
      Number.isFinite(parsed.expiresAt)
    ) {
      return {
        accessToken: parsed.accessToken,
        tokenType: parsed.tokenType,
        expiresAt: parsed.expiresAt,
      };
    }
    return null;
  } catch {
    return null;
  }
}

export async function getAccessToken(
  options: GetAccessTokenOptions,
): Promise<AccessTokenResult> {
  const creds = parseServiceAccount(options.credentials, options.tokenUri);
  const scope = normalizeScope(options.scope);
  const subject = options.subject?.trim() || undefined;
  const refreshBufferSeconds =
    options.refreshBufferSeconds ?? DEFAULT_REFRESH_BUFFER_SECONDS;
  const cache = options.cache === false ? null : (options.cache ?? defaultTokenCache);
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  const cacheKey = `at:${await sha256Hex(
    `${creds.clientEmail}\n${creds.tokenUri}\n${scope}\n${subject ?? ""}`,
  )}`;

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (cache && !options.forceRefresh) {
    const cachedRaw = await cache.get(cacheKey);
    if (cachedRaw) {
      const cached = parseCachedAccessToken(cachedRaw);
      if (cached && cached.expiresAt - nowSeconds > refreshBufferSeconds) {
        return {
          accessToken: cached.accessToken,
          tokenType: cached.tokenType,
          expiresAt: cached.expiresAt,
          expiresIn: Math.max(0, cached.expiresAt - nowSeconds),
        };
      }
    }
  }

  if (!options.forceRefresh) {
    const existing = inFlightAccessTokens.get(cacheKey);
    if (existing) {
      return existing;
    }
  }

  const exchange = (async (): Promise<AccessTokenResult> => {
    const iat = Math.floor(Date.now() / 1000);
    const header: Record<string, unknown> = { alg: "RS256", typ: "JWT" };
    if (creds.privateKeyId) {
      header["kid"] = creds.privateKeyId;
    }

    const payload: Record<string, unknown> = {
      iss: creds.clientEmail,
      scope,
      aud: creds.tokenUri,
      iat,
      exp: iat + 3600,
    };
    if (subject) {
      payload["sub"] = subject;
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
        `Google OAuth token exchange failed (HTTP ${response.status})${detail ? `: ${detail.slice(0, 300)}` : ""}`,
        { status: response.status },
      );
    }

    let data: Record<string, unknown>;
    try {
      data = (await response.json()) as Record<string, unknown>;
    } catch (cause) {
      throw new GoogleAuthError(
        "TOKEN_EXCHANGE_FAILED",
        "Google OAuth token response is not valid JSON",
        { cause },
      );
    }

    const accessToken =
      typeof data["access_token"] === "string" ? data["access_token"] : "";
    if (!accessToken) {
      throw new GoogleAuthError(
        "TOKEN_EXCHANGE_FAILED",
        "Google OAuth token response missing access_token",
      );
    }

    const rawExpiresIn = Number(data["expires_in"]);
    const expiresIn =
      Number.isFinite(rawExpiresIn) && rawExpiresIn > 0 ? rawExpiresIn : 3600;
    const tokenType =
      typeof data["token_type"] === "string" && data["token_type"].trim()
        ? data["token_type"].trim()
        : "Bearer";
    const expiresAt = iat + Math.floor(expiresIn);

    if (cache) {
      const serialized = JSON.stringify({ accessToken, tokenType, expiresAt });
      await persistCacheEntry(
        cache,
        cacheKey,
        serialized,
        Math.floor(expiresIn),
        options.ctx,
        options.waitUntil,
      );
    }

    return { accessToken, tokenType, expiresAt, expiresIn: Math.floor(expiresIn) };
  })();

  if (!options.forceRefresh) {
    inFlightAccessTokens.set(cacheKey, exchange);
    try {
      return await exchange;
    } finally {
      inFlightAccessTokens.delete(cacheKey);
    }
  }

  return exchange;
}

export async function getAuthHeaders(
  options: GetAccessTokenOptions,
): Promise<Record<string, string>> {
  const token = await getAccessToken(options);
  return {
    Authorization: `${token.tokenType} ${token.accessToken}`,
  };
}
