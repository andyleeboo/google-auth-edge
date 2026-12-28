import { registerCacheClearHook } from "./cache.js";
import { importRsaPublicJwk, importRsaPublicX509Cert } from "./crypto.js";
import { GoogleAuthError } from "./errors.js";
import { assertSecureUrl, DEFAULT_TIMEOUT_MS, fetchWithTimeout } from "./http.js";

const DEFAULT_JWKS_TTL_SECONDS = 3600;
const MIN_JWKS_TTL_SECONDS = 60;
const MAX_JWKS_TTL_SECONDS = 86_400;
const DEFAULT_MIN_REFRESH_INTERVAL_MS = 10_000;

interface JwksCacheEntry {
  keys: Map<string, CryptoKey>;
  expiresAtMs: number;
  lastFetchMs: number;
  inFlight: Promise<Map<string, CryptoKey>> | null;
}

export interface JwksManagerOptions {
  minRefreshIntervalMs?: number;
}

export interface JwksLookupOptions {
  fetch?: typeof globalThis.fetch;
  timeoutMs?: number;
  nowMs?: number;
}

function parseMaxAgeSeconds(cacheControl: string | null): number {
  if (!cacheControl) {
    return DEFAULT_JWKS_TTL_SECONDS;
  }
  const match = cacheControl.match(/max-age=(\d+)/i);
  if (!match?.[1]) {
    return DEFAULT_JWKS_TTL_SECONDS;
  }
  const parsed = Number.parseInt(match[1], 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return DEFAULT_JWKS_TTL_SECONDS;
  }
  return Math.min(MAX_JWKS_TTL_SECONDS, Math.max(MIN_JWKS_TTL_SECONDS, parsed));
}

export class JwksManager {
  private readonly cache = new Map<string, JwksCacheEntry>();
  private readonly minRefreshIntervalMs: number;

  constructor(options: JwksManagerOptions = {}) {
    this.minRefreshIntervalMs =
      options.minRefreshIntervalMs ?? DEFAULT_MIN_REFRESH_INTERVAL_MS;
  }

  clear(): void {
    this.cache.clear();
  }

  async getKey(
    jwksUri: string,
    kid: string,
    options: JwksLookupOptions = {},
  ): Promise<CryptoKey> {
    assertSecureUrl(jwksUri, "jwksUri", "JWKS_FETCH_FAILED");
    const fetchImpl = options.fetch ?? globalThis.fetch;
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const nowMs = options.nowMs ?? Date.now();

    let entry = this.cache.get(jwksUri);
    if (entry && nowMs < entry.expiresAtMs) {
      const hit = entry.keys.get(kid);
      if (hit) {
        return hit;
      }
      // Key miss on a fresh cache: allow at most one rotation refresh per cooldown window.
      if (nowMs - entry.lastFetchMs < this.minRefreshIntervalMs) {
        throw new GoogleAuthError(
          "KEY_NOT_FOUND",
          `Public key "${kid}" not found in JWKS`,
        );
      }
    }

    const keys = await this.refresh(jwksUri, fetchImpl, timeoutMs, nowMs);
    const key = keys.get(kid);
    if (!key) {
      throw new GoogleAuthError(
        "KEY_NOT_FOUND",
        `Public key "${kid}" not found in JWKS`,
      );
    }
    return key;
  }

  private async refresh(
    jwksUri: string,
    fetchImpl: typeof globalThis.fetch,
    timeoutMs: number,
    nowMs: number,
  ): Promise<Map<string, CryptoKey>> {
    const existing = this.cache.get(jwksUri);
    if (existing?.inFlight) {
      return existing.inFlight;
    }

    const entry: JwksCacheEntry = existing ?? {
      keys: new Map<string, CryptoKey>(),
      expiresAtMs: 0,
      lastFetchMs: 0,
      inFlight: null,
    };
    this.cache.set(jwksUri, entry);

    const request = this.fetchAndParse(jwksUri, fetchImpl, timeoutMs)
      .then(({ keys, ttlSeconds }) => {
        entry.keys = keys;
        entry.lastFetchMs = nowMs;
        entry.expiresAtMs = nowMs + ttlSeconds * 1000;
        return keys;
      })
      .finally(() => {
        entry.inFlight = null;
      });

    entry.inFlight = request;
    return request;
  }

  private async fetchAndParse(
    jwksUri: string,
    fetchImpl: typeof globalThis.fetch,
    timeoutMs: number,
  ): Promise<{ keys: Map<string, CryptoKey>; ttlSeconds: number }> {
    const response = await fetchWithTimeout(
      fetchImpl,
      jwksUri,
      { method: "GET" },
      timeoutMs,
    );

    if (!response.ok) {
      throw new GoogleAuthError(
        "JWKS_FETCH_FAILED",
        `Failed to fetch JWKS from ${jwksUri} (HTTP ${response.status})`,
        { status: response.status },
      );
    }

    let body: unknown;
    try {
      body = await response.json();
    } catch (cause) {
      throw new GoogleAuthError(
        "JWKS_FETCH_FAILED",
        `JWKS response from ${jwksUri} is not valid JSON`,
        { cause },
      );
    }

    const keys = new Map<string, CryptoKey>();
    const jwkList =
      body !== null &&
      typeof body === "object" &&
      Array.isArray((body as { keys?: unknown }).keys)
        ? (body as { keys: unknown[] }).keys
        : null;

    if (jwkList) {
      for (const candidate of jwkList) {
        if (candidate === null || typeof candidate !== "object") {
          continue;
        }
        const jwk = candidate as JsonWebKey & { kid?: unknown; use?: unknown };
        if (
          jwk.kty !== "RSA" ||
          typeof jwk.kid !== "string" ||
          !jwk.kid ||
          (jwk.alg !== undefined && jwk.alg !== "RS256") ||
          (jwk.use !== undefined && jwk.use !== "sig")
        ) {
          continue;
        }
        const cryptoKey = await importRsaPublicJwk(jwk);
        keys.set(jwk.kid, cryptoKey);
      }
    } else if (body !== null && typeof body === "object" && !Array.isArray(body)) {
      for (const [kid, value] of Object.entries(body as Record<string, unknown>)) {
        if (
          typeof kid === "string" &&
          kid.length > 0 &&
          typeof value === "string" &&
          value.includes("-----BEGIN CERTIFICATE-----")
        ) {
          const cryptoKey = await importRsaPublicX509Cert(value);
          keys.set(kid, cryptoKey);
        }
      }
      if (keys.size === 0) {
        throw new GoogleAuthError(
          "JWKS_FETCH_FAILED",
          `JWKS response from ${jwksUri} missing keys array or X.509 PEM certificates`,
        );
      }
    } else {
      throw new GoogleAuthError(
        "JWKS_FETCH_FAILED",
        `JWKS response from ${jwksUri} missing keys array or X.509 PEM certificates`,
      );
    }

    const ttlSeconds = parseMaxAgeSeconds(
      response.headers.get("cache-control"),
    );
    return { keys, ttlSeconds };
  }
}

export const defaultJwksManager = new JwksManager();

export function clearJwksCache(): void {
  defaultJwksManager.clear();
}

registerCacheClearHook(clearJwksCache);
