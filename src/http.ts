import { GoogleAuthError, type GoogleAuthErrorCode } from "./errors.js";

export const DEFAULT_TIMEOUT_MS = 10_000;

function isLoopbackHost(hostname: string): boolean {
  return (
    hostname === "localhost" ||
    hostname === "127.0.0.1" ||
    hostname === "::1" ||
    hostname === "[::1]"
  );
}

export function assertSecureUrl(
  url: string,
  label: string,
  code: GoogleAuthErrorCode,
): string {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch (cause) {
    throw new GoogleAuthError(code, `${label} is not a valid URL: "${url}"`, {
      cause,
    });
  }

  if (parsed.protocol === "https:") {
    return url;
  }

  if (parsed.protocol === "http:" && isLoopbackHost(parsed.hostname)) {
    return url;
  }

  throw new GoogleAuthError(
    code,
    `${label} must use https:// (or http:// on localhost for local testing), got "${parsed.protocol}//${parsed.host}"`,
  );
}

export async function fetchWithTimeout(
  fetchImpl: typeof globalThis.fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number = DEFAULT_TIMEOUT_MS,
): Promise<Response> {
  const controller = new AbortController();
  const externalSignal = init.signal;
  let abortedByTimeout = false;

  const onExternalAbort = (): void => {
    controller.abort(externalSignal?.reason);
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort(externalSignal.reason);
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  const timer = setTimeout(() => {
    abortedByTimeout = true;
    controller.abort();
  }, timeoutMs);

  try {
    return await fetchImpl(url, {
      ...init,
      signal: controller.signal,
    });
  } catch (cause) {
    if (abortedByTimeout) {
      throw new GoogleAuthError(
        "TIMEOUT",
        `Request timed out after ${timeoutMs}ms`,
        { cause },
      );
    }
    throw cause;
  } finally {
    clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener("abort", onExternalAbort);
    }
  }
}
