export interface ServiceAccountCredentials {
  type?: string;
  project_id?: string;
  private_key_id?: string;
  private_key: string;
  client_email: string;
  token_uri?: string;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
}

export interface TokenCache {
  get(key: string): Promise<string | null | undefined> | string | null | undefined;
  set(key: string, value: string, ttlSeconds: number): Promise<void> | void;
}

export interface KvNamespaceLike {
  get(key: string, type?: "text"): Promise<string | null>;
  put(
    key: string,
    value: string,
    options?: { expirationTtl?: number },
  ): Promise<void>;
}

export interface AccessTokenResult {
  accessToken: string;
  tokenType: string;
  expiresAt: number;
  expiresIn: number;
}

export interface IdTokenResult {
  idToken: string;
  expiresAt: number;
  expiresIn: number;
}

export interface CommonAuthOptions {
  tokenUri?: string;
  cache?: TokenCache | false;
  refreshBufferSeconds?: number;
  forceRefresh?: boolean;
  ctx?: ExecutionContextLike;
  waitUntil?: (promise: Promise<unknown>) => void;
  fetch?: typeof globalThis.fetch;
  timeoutMs?: number;
}

export interface GetAccessTokenOptions extends CommonAuthOptions {
  credentials: ServiceAccountCredentials | string;
  scope: string | readonly string[];
  subject?: string;
}

export interface GetIdTokenOptions extends CommonAuthOptions {
  credentials: ServiceAccountCredentials | string;
  targetAudience: string;
  includeEmail?: boolean;
}

export interface VerifyGoogleIdTokenOptions {
  audience: string | readonly string[];
  issuers?: readonly string[];
  hostedDomain?: string | readonly string[];
  nonce?: string;
  requireEmailVerified?: boolean;
  clockToleranceSeconds?: number;
  jwksUri?: string;
  fetch?: typeof globalThis.fetch;
  timeoutMs?: number;
  nowSeconds?: number;
}

export interface VerifyFirebaseIdTokenOptions {
  projectId: string | readonly string[];
  clockToleranceSeconds?: number;
  jwksUri?: string;
  allowUnsignedEmulatorTokens?: boolean;
  fetch?: typeof globalThis.fetch;
  timeoutMs?: number;
  nowSeconds?: number;
}

export interface VerifyFirebaseSessionCookieOptions {
  projectId: string | readonly string[];
  clockToleranceSeconds?: number;
  jwksUri?: string;
  allowUnsignedEmulatorTokens?: boolean;
  fetch?: typeof globalThis.fetch;
  timeoutMs?: number;
  nowSeconds?: number;
}

export interface GoogleIdTokenPayload {
  iss: string;
  sub: string;
  aud: string | string[];
  exp: number;
  iat: number;
  nbf?: number;
  email?: string;
  email_verified?: boolean;
  hd?: string;
  name?: string;
  given_name?: string;
  family_name?: string;
  picture?: string;
  locale?: string;
  nonce?: string;
  azp?: string;
  at_hash?: string;
  [key: string]: unknown;
}

export interface FirebaseIdentities {
  identities?: Record<string, unknown>;
  sign_in_provider?: string;
  sign_in_second_factor?: string;
  second_factor_identifier?: string;
  tenant?: string;
  [key: string]: unknown;
}

export interface FirebaseIdTokenPayload {
  iss: string;
  sub: string;
  uid: string;
  aud: string;
  exp: number;
  iat: number;
  auth_time: number;
  email?: string;
  email_verified?: boolean;
  phone_number?: string;
  name?: string;
  picture?: string;
  firebase?: FirebaseIdentities;
  [key: string]: unknown;
}

export interface GoogleAuthClientOptions extends CommonAuthOptions {
  credentials: ServiceAccountCredentials | string;
  scope?: string | readonly string[];
  subject?: string;
  targetAudience?: string;
  includeEmail?: boolean;
}

export interface AuthenticatedFetchInit extends RequestInit {
  scope?: string | readonly string[];
  subject?: string;
  targetAudience?: string;
  includeEmail?: boolean;
  forceRefresh?: boolean;
}

export interface GoogleAuthClient {
  getAccessToken(
    overrides?: Partial<Omit<GetAccessTokenOptions, "credentials">>,
  ): Promise<AccessTokenResult>;
  getAuthHeaders(
    overrides?: Partial<Omit<GetAccessTokenOptions, "credentials">>,
  ): Promise<Record<string, string>>;
  getIdToken(
    overrides?: Partial<Omit<GetIdTokenOptions, "credentials">>,
  ): Promise<IdTokenResult>;
  fetch(
    input: RequestInfo | URL,
    init?: AuthenticatedFetchInit,
  ): Promise<Response>;
}
