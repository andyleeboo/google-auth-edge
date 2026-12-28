import { getAccessToken, getAuthHeaders } from "./access-token.js";
import { GoogleAuthError } from "./errors.js";
import { getIdToken } from "./id-token.js";
import type {
  AuthenticatedFetchInit,
  GetAccessTokenOptions,
  GetIdTokenOptions,
  GoogleAuthClient,
  GoogleAuthClientOptions,
} from "./types.js";

function isReadableStreamBody(body: BodyInit | null | undefined): boolean {
  return (
    typeof ReadableStream !== "undefined" &&
    body !== null &&
    body !== undefined &&
    body instanceof ReadableStream
  );
}

export function createGoogleAuthClient(
  clientOptions: GoogleAuthClientOptions,
): GoogleAuthClient {
  const buildAccessOptions = (
    overrides: Partial<Omit<GetAccessTokenOptions, "credentials">> = {},
  ): GetAccessTokenOptions => {
    const scope = overrides.scope ?? clientOptions.scope;
    if (!scope) {
      throw new GoogleAuthError(
        "INVALID_CREDENTIALS",
        "scope is required when requesting an access token",
      );
    }
    return {
      credentials: clientOptions.credentials,
      scope,
      subject: overrides.subject ?? clientOptions.subject,
      tokenUri: overrides.tokenUri ?? clientOptions.tokenUri,
      cache: overrides.cache ?? clientOptions.cache,
      refreshBufferSeconds:
        overrides.refreshBufferSeconds ?? clientOptions.refreshBufferSeconds,
      forceRefresh: overrides.forceRefresh ?? clientOptions.forceRefresh,
      ctx: overrides.ctx ?? clientOptions.ctx,
      waitUntil: overrides.waitUntil ?? clientOptions.waitUntil,
      fetch: overrides.fetch ?? clientOptions.fetch,
      timeoutMs: overrides.timeoutMs ?? clientOptions.timeoutMs,
    };
  };

  const buildIdOptions = (
    overrides: Partial<Omit<GetIdTokenOptions, "credentials">> = {},
  ): GetIdTokenOptions => {
    const targetAudience =
      overrides.targetAudience ?? clientOptions.targetAudience;
    if (!targetAudience) {
      throw new GoogleAuthError(
        "INVALID_CREDENTIALS",
        "targetAudience is required when requesting an ID token",
      );
    }
    return {
      credentials: clientOptions.credentials,
      targetAudience,
      includeEmail: overrides.includeEmail ?? clientOptions.includeEmail,
      tokenUri: overrides.tokenUri ?? clientOptions.tokenUri,
      cache: overrides.cache ?? clientOptions.cache,
      refreshBufferSeconds:
        overrides.refreshBufferSeconds ?? clientOptions.refreshBufferSeconds,
      forceRefresh: overrides.forceRefresh ?? clientOptions.forceRefresh,
      ctx: overrides.ctx ?? clientOptions.ctx,
      waitUntil: overrides.waitUntil ?? clientOptions.waitUntil,
      fetch: overrides.fetch ?? clientOptions.fetch,
      timeoutMs: overrides.timeoutMs ?? clientOptions.timeoutMs,
    };
  };

  const getAuthorizationHeader = async (
    init: AuthenticatedFetchInit,
    forceRefresh: boolean,
  ): Promise<string> => {
    const useIdToken = Boolean(
      init.targetAudience ?? (!init.scope && clientOptions.targetAudience && !clientOptions.scope),
    );
    if (useIdToken) {
      const result = await getIdToken(
        buildIdOptions({
          targetAudience: init.targetAudience,
          includeEmail: init.includeEmail,
          forceRefresh,
        }),
      );
      return `Bearer ${result.idToken}`;
    }
    const result = await getAccessToken(
      buildAccessOptions({
        scope: init.scope,
        subject: init.subject,
        forceRefresh,
      }),
    );
    return `${result.tokenType} ${result.accessToken}`;
  };

  return {
    getAccessToken(overrides) {
      return getAccessToken(buildAccessOptions(overrides));
    },
    getAuthHeaders(overrides) {
      return getAuthHeaders(buildAccessOptions(overrides));
    },
    getIdToken(overrides) {
      return getIdToken(buildIdOptions(overrides));
    },
    async fetch(input, init = {}) {
      const {
        scope: _scope,
        subject: _subject,
        targetAudience: _targetAudience,
        includeEmail: _includeEmail,
        forceRefresh,
        ...requestInit
      } = init;

      const fetchImpl = clientOptions.fetch ?? globalThis.fetch;
      const send = async (refresh: boolean): Promise<Response> => {
        const authHeader = await getAuthorizationHeader(init, refresh);
        const baseHeaders =
          requestInit.headers ??
          (input instanceof Request ? input.headers : undefined);
        const headers = new Headers(baseHeaders);
        headers.set("Authorization", authHeader);
        return fetchImpl(input, { ...requestInit, headers });
      };

      const firstResponse = await send(Boolean(forceRefresh));
      if (firstResponse.status !== 401 || isReadableStreamBody(requestInit.body)) {
        return firstResponse;
      }

      return send(true);
    },
  };
}
