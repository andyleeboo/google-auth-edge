import type {
  ExecutionContextLike,
  KvNamespaceLike,
  TokenCache,
} from "./types.js";

interface CacheEntry {
  value: string;
  expiresAtMs: number;
}

export class MemoryTokenCache implements TokenCache {
  private readonly entries = new Map<string, CacheEntry>();
  private readonly maxEntries: number;

  constructor(maxEntries = 256) {
    this.maxEntries = maxEntries;
  }

  get(key: string): string | null {
    const entry = this.entries.get(key);
    if (!entry) {
      return null;
    }
    if (Date.now() >= entry.expiresAtMs) {
      this.entries.delete(key);
      return null;
    }
    return entry.value;
  }

  set(key: string, value: string, ttlSeconds: number): void {
    const ttlMs = Math.floor(ttlSeconds) * 1000;
    if (ttlMs <= 0) {
      this.entries.delete(key);
      return;
    }
    if (!this.entries.has(key) && this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey !== undefined) {
        this.entries.delete(oldestKey);
      }
    }
    this.entries.set(key, {
      value,
      expiresAtMs: Date.now() + ttlMs,
    });
  }

  clear(): void {
    this.entries.clear();
  }
}

export const defaultTokenCache = new MemoryTokenCache(256);

export interface KvCacheOptions {
  prefix?: string;
}

export function createKvCache(
  kv: KvNamespaceLike,
  options: KvCacheOptions = {},
): TokenCache {
  const prefix = options.prefix ?? "gae:";
  return {
    async get(key: string): Promise<string | null> {
      return kv.get(`${prefix}${key}`, "text");
    },
    async set(key: string, value: string, ttlSeconds: number): Promise<void> {
      // Cloudflare Workers KV rejects expirationTtl values below 60 seconds.
      const expirationTtl = Math.max(60, Math.floor(ttlSeconds));
      await kv.put(`${prefix}${key}`, value, { expirationTtl });
    },
  };
}

export function scheduleBackground(
  promise: Promise<unknown>,
  ctx?: ExecutionContextLike,
  waitUntil?: (promise: Promise<unknown>) => void,
): void {
  const safe = promise.catch(() => undefined);
  try {
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(safe);
      return;
    }
    if (typeof waitUntil === "function") {
      waitUntil(safe);
    }
  } catch {
    // Ignore detached ExecutionContext Illegal invocation errors on Cloudflare Workers.
  }
}

export async function persistCacheEntry(
  cache: TokenCache,
  key: string,
  value: string,
  ttlSeconds: number,
  ctx?: ExecutionContextLike,
  waitUntil?: (promise: Promise<unknown>) => void,
): Promise<void> {
  const hasBackgroundHook =
    Boolean(ctx && typeof ctx.waitUntil === "function") ||
    typeof waitUntil === "function";

  if (hasBackgroundHook) {
    scheduleBackground(
      Promise.resolve().then(() => cache.set(key, value, ttlSeconds)),
      ctx,
      waitUntil,
    );
    return;
  }

  await cache.set(key, value, ttlSeconds);
}

const clearHooks: Array<() => void> = [];

export function registerCacheClearHook(hook: () => void): void {
  clearHooks.push(hook);
}

export function clearDefaultCaches(): void {
  defaultTokenCache.clear();
  for (const hook of clearHooks) {
    hook();
  }
}
