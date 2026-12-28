export { getAccessToken, getAuthHeaders } from "./access-token.js";
export {
  clearDefaultCaches,
  createKvCache,
  defaultTokenCache,
  MemoryTokenCache,
} from "./cache.js";
export type { KvCacheOptions } from "./cache.js";
export { createGoogleAuthClient } from "./client.js";
export { clearPrivateKeyCache } from "./crypto.js";
export { parseServiceAccount, DEFAULT_TOKEN_URI } from "./credentials.js";
export type { NormalizedCredentials } from "./credentials.js";
export { GoogleAuthError } from "./errors.js";
export type { GoogleAuthErrorCode, GoogleAuthErrorOptions } from "./errors.js";
export { getIdToken } from "./id-token.js";
export { clearJwksCache, defaultJwksManager, JwksManager } from "./jwks.js";
export type { JwksLookupOptions, JwksManagerOptions } from "./jwks.js";
export {
  FIREBASE_ID_TOKEN_JWKS_URI,
  FIREBASE_SESSION_COOKIE_CERTS_URI,
  GOOGLE_OIDC_JWKS_URI,
  verifyFirebaseIdToken,
  verifyFirebaseSessionCookie,
  verifyGoogleIdToken,
} from "./verify.js";
export type {
  AccessTokenResult,
  AuthenticatedFetchInit,
  CommonAuthOptions,
  ExecutionContextLike,
  FirebaseIdentities,
  FirebaseIdTokenPayload,
  GetAccessTokenOptions,
  GetIdTokenOptions,
  GoogleAuthClient,
  GoogleAuthClientOptions,
  GoogleIdTokenPayload,
  IdTokenResult,
  KvNamespaceLike,
  ServiceAccountCredentials,
  TokenCache,
  VerifyFirebaseIdTokenOptions,
  VerifyFirebaseSessionCookieOptions,
  VerifyGoogleIdTokenOptions,
} from "./types.js";
