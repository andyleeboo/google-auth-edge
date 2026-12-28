export type GoogleAuthErrorCode =
  | "INVALID_CREDENTIALS"
  | "CRYPTO_ERROR"
  | "TOKEN_EXCHANGE_FAILED"
  | "JWKS_FETCH_FAILED"
  | "INVALID_TOKEN"
  | "TOKEN_EXPIRED"
  | "TOKEN_NOT_YET_VALID"
  | "INVALID_AUDIENCE"
  | "INVALID_ISSUER"
  | "INVALID_CLAIM"
  | "KEY_NOT_FOUND"
  | "TIMEOUT";

export interface GoogleAuthErrorOptions {
  status?: number;
  cause?: unknown;
}

export class GoogleAuthError extends Error {
  readonly code: GoogleAuthErrorCode;
  readonly status?: number;
  override readonly cause?: unknown;

  constructor(
    code: GoogleAuthErrorCode,
    message: string,
    options: GoogleAuthErrorOptions = {},
  ) {
    super(message);
    this.name = "GoogleAuthError";
    this.code = code;
    this.status = options.status;
    this.cause = options.cause;
  }
}
