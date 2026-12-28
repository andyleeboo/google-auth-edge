import { decodeJsonBase64Url } from "./base64url.js";
import { verifyRs256Signature } from "./crypto.js";
import { GoogleAuthError } from "./errors.js";
import { defaultJwksManager } from "./jwks.js";
import type {
  FirebaseIdTokenPayload,
  GoogleIdTokenPayload,
  VerifyFirebaseIdTokenOptions,
  VerifyFirebaseSessionCookieOptions,
  VerifyGoogleIdTokenOptions,
} from "./types.js";

export const GOOGLE_OIDC_JWKS_URI = "https://www.googleapis.com/oauth2/v3/certs";
export const FIREBASE_ID_TOKEN_JWKS_URI =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
export const FIREBASE_SESSION_COOKIE_CERTS_URI =
  "https://www.googleapis.com/identitytoolkit/v3/relyingparty/publicKeys";

const DEFAULT_GOOGLE_ISSUERS = [
  "https://accounts.google.com",
  "accounts.google.com",
];
const DEFAULT_CLOCK_TOLERANCE_SECONDS = 5;

interface JwtHeader {
  alg?: unknown;
  kid?: unknown;
  typ?: unknown;
}

interface ParsedJwt {
  header: JwtHeader;
  payload: Record<string, unknown>;
  signingInput: string;
  signatureSegment: string;
}

function parseJwtParts(token: string): ParsedJwt {
  if (typeof token !== "string") {
    throw new GoogleAuthError("INVALID_TOKEN", "JWT must be a string");
  }
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1]) {
    throw new GoogleAuthError(
      "INVALID_TOKEN",
      "JWT must have exactly three dot-separated segments",
    );
  }
  const header = decodeJsonBase64Url<unknown>(parts[0]);
  if (header === null || typeof header !== "object" || Array.isArray(header)) {
    throw new GoogleAuthError("INVALID_TOKEN", "JWT header must be an object");
  }
  const payload = decodeJsonBase64Url<unknown>(parts[1]);
  if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
    throw new GoogleAuthError("INVALID_TOKEN", "JWT payload must be an object");
  }

  return {
    header: header as JwtHeader,
    payload: payload as Record<string, unknown>,
    signingInput: `${parts[0]}.${parts[1]}`,
    signatureSegment: parts[2] ?? "",
  };
}

function matchesAudience(
  tokenAud: unknown,
  allowedAudiences: string[],
): boolean {
  if (typeof tokenAud === "string") {
    return allowedAudiences.includes(tokenAud);
  }
  if (Array.isArray(tokenAud)) {
    return tokenAud.some(
      (entry) => typeof entry === "string" && allowedAudiences.includes(entry),
    );
  }
  return false;
}

function assertFiniteNumber(value: unknown, claimName: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new GoogleAuthError(
      "INVALID_CLAIM",
      `JWT claim "${claimName}" must be a finite number`,
    );
  }
  return value;
}

export async function verifyGoogleIdToken(
  token: string,
  options: VerifyGoogleIdTokenOptions,
): Promise<GoogleIdTokenPayload> {
  const allowedAudiences = (
    Array.isArray(options.audience) ? [...options.audience] : [options.audience]
  )
    .map((a) => a.trim())
    .filter(Boolean);
  if (allowedAudiences.length === 0) {
    throw new GoogleAuthError(
      "INVALID_AUDIENCE",
      "At least one expected audience is required",
    );
  }

  const parsed = parseJwtParts(token);
  if (parsed.header.alg !== "RS256") {
    throw new GoogleAuthError(
      "INVALID_TOKEN",
      `Unsupported JWT alg "${String(parsed.header.alg)}"; expected "RS256"`,
    );
  }
  if (typeof parsed.header.kid !== "string" || !parsed.header.kid) {
    throw new GoogleAuthError(
      "INVALID_TOKEN",
      "JWT header missing non-empty kid",
    );
  }
  if (!parsed.signatureSegment) {
    throw new GoogleAuthError("INVALID_TOKEN", "JWT signature is empty");
  }

  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const tolerance =
    options.clockToleranceSeconds ?? DEFAULT_CLOCK_TOLERANCE_SECONDS;
  const jwksUri = options.jwksUri ?? GOOGLE_OIDC_JWKS_URI;

  const key = await defaultJwksManager.getKey(jwksUri, parsed.header.kid, {
    fetch: options.fetch,
    timeoutMs: options.timeoutMs,
    nowMs: nowSeconds * 1000,
  });

  const validSig = await verifyRs256Signature(
    parsed.signingInput,
    parsed.signatureSegment,
    key,
  );
  if (!validSig) {
    throw new GoogleAuthError(
      "INVALID_TOKEN",
      "JWT RS256 signature verification failed",
    );
  }

  const payload = parsed.payload;
  const allowedIssuers = options.issuers ?? DEFAULT_GOOGLE_ISSUERS;
  if (typeof payload["iss"] !== "string" || !allowedIssuers.includes(payload["iss"])) {
    throw new GoogleAuthError(
      "INVALID_ISSUER",
      `Unexpected JWT issuer "${String(payload["iss"])}"`,
    );
  }

  if (!matchesAudience(payload["aud"], allowedAudiences)) {
    throw new GoogleAuthError(
      "INVALID_AUDIENCE",
      "JWT audience does not match expected audience",
    );
  }

  const exp = assertFiniteNumber(payload["exp"], "exp");
  if (nowSeconds - tolerance >= exp) {
    throw new GoogleAuthError("TOKEN_EXPIRED", "JWT has expired");
  }

  if (payload["nbf"] !== undefined) {
    const nbf = assertFiniteNumber(payload["nbf"], "nbf");
    if (nowSeconds + tolerance < nbf) {
      throw new GoogleAuthError("TOKEN_NOT_YET_VALID", "JWT is not valid yet");
    }
  }

  const iat = assertFiniteNumber(payload["iat"], "iat");
  if (iat > nowSeconds + tolerance) {
    throw new GoogleAuthError(
      "TOKEN_NOT_YET_VALID",
      "JWT issued-at (iat) is in the future",
    );
  }

  if (typeof payload["sub"] !== "string" || !payload["sub"]) {
    throw new GoogleAuthError(
      "INVALID_CLAIM",
      'JWT claim "sub" must be a non-empty string',
    );
  }

  if (options.hostedDomain !== undefined) {
    const allowedDomains = Array.isArray(options.hostedDomain)
      ? [...options.hostedDomain]
      : [options.hostedDomain];
    if (
      typeof payload["hd"] !== "string" ||
      !allowedDomains.includes(payload["hd"])
    ) {
      throw new GoogleAuthError(
        "INVALID_CLAIM",
        `JWT hosted domain "${String(payload["hd"])}" is not allowed`,
      );
    }
  }

  if (options.nonce !== undefined && payload["nonce"] !== options.nonce) {
    throw new GoogleAuthError("INVALID_CLAIM", "JWT nonce does not match");
  }

  if (options.requireEmailVerified && payload["email_verified"] !== true) {
    throw new GoogleAuthError(
      "INVALID_CLAIM",
      "JWT email_verified claim must be true",
    );
  }

  return payload as GoogleIdTokenPayload;
}

interface FirebaseVerifySpec {
  defaultJwksUri: string;
  issuerPrefix: string;
  label: string;
}

async function verifyFirebaseJwt(
  token: string,
  options: VerifyFirebaseIdTokenOptions | VerifyFirebaseSessionCookieOptions,
  spec: FirebaseVerifySpec,
): Promise<FirebaseIdTokenPayload> {
  const allowedProjects = (
    typeof options.projectId === "string"
      ? [options.projectId]
      : [...options.projectId]
  )
    .map((p) => p.trim())
    .filter(Boolean);
  if (allowedProjects.length === 0) {
    throw new GoogleAuthError(
      "INVALID_AUDIENCE",
      "At least one non-empty Firebase projectId is required",
    );
  }

  const parsed = parseJwtParts(token);
  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const tolerance =
    options.clockToleranceSeconds ?? DEFAULT_CLOCK_TOLERANCE_SECONDS;

  const isUnsignedEmulatorToken =
    options.allowUnsignedEmulatorTokens === true &&
    parsed.header.alg === "none" &&
    parsed.signatureSegment === "";

  if (!isUnsignedEmulatorToken) {
    if (parsed.header.alg !== "RS256") {
      throw new GoogleAuthError(
        "INVALID_TOKEN",
        `Unsupported ${spec.label} alg "${String(parsed.header.alg)}"; expected "RS256"`,
      );
    }
    if (typeof parsed.header.kid !== "string" || !parsed.header.kid) {
      throw new GoogleAuthError(
        "INVALID_TOKEN",
        `${spec.label} header missing non-empty kid`,
      );
    }
    if (!parsed.signatureSegment) {
      throw new GoogleAuthError(
        "INVALID_TOKEN",
        `${spec.label} signature is empty`,
      );
    }

    const jwksUri = options.jwksUri ?? spec.defaultJwksUri;
    const key = await defaultJwksManager.getKey(jwksUri, parsed.header.kid, {
      fetch: options.fetch,
      timeoutMs: options.timeoutMs,
      nowMs: nowSeconds * 1000,
    });
    const validSig = await verifyRs256Signature(
      parsed.signingInput,
      parsed.signatureSegment,
      key,
    );
    if (!validSig) {
      throw new GoogleAuthError(
        "INVALID_TOKEN",
        `${spec.label} RS256 signature verification failed`,
      );
    }
  }

  const payload = parsed.payload;
  const aud = payload["aud"];
  if (typeof aud !== "string" || !allowedProjects.includes(aud)) {
    throw new GoogleAuthError(
      "INVALID_AUDIENCE",
      `${spec.label} audience "${String(aud)}" does not match allowed projectId`,
    );
  }
  const expectedIssuer = `${spec.issuerPrefix}${aud}`;
  if (payload["iss"] !== expectedIssuer) {
    throw new GoogleAuthError(
      "INVALID_ISSUER",
      `${spec.label} issuer "${String(payload["iss"])}" does not match "${expectedIssuer}"`,
    );
  }

  const sub = payload["sub"];
  if (typeof sub !== "string" || sub.length === 0 || sub.length > 128) {
    throw new GoogleAuthError(
      "INVALID_CLAIM",
      `${spec.label} claim "sub" must be a non-empty string of at most 128 characters`,
    );
  }

  const exp = assertFiniteNumber(payload["exp"], "exp");
  if (nowSeconds - tolerance >= exp) {
    throw new GoogleAuthError("TOKEN_EXPIRED", `${spec.label} has expired`);
  }

  const iat = assertFiniteNumber(payload["iat"], "iat");
  if (iat > nowSeconds + tolerance) {
    throw new GoogleAuthError(
      "TOKEN_NOT_YET_VALID",
      `${spec.label} issued-at (iat) is in the future`,
    );
  }

  const authTime = assertFiniteNumber(payload["auth_time"], "auth_time");
  if (authTime > nowSeconds + tolerance) {
    throw new GoogleAuthError(
      "TOKEN_NOT_YET_VALID",
      `${spec.label} auth_time is in the future`,
    );
  }

  return {
    ...payload,
    uid: sub,
  } as FirebaseIdTokenPayload;
}

export async function verifyFirebaseIdToken(
  token: string,
  options: VerifyFirebaseIdTokenOptions,
): Promise<FirebaseIdTokenPayload> {
  return verifyFirebaseJwt(token, options, {
    defaultJwksUri: FIREBASE_ID_TOKEN_JWKS_URI,
    issuerPrefix: "https://securetoken.google.com/",
    label: "Firebase JWT",
  });
}

export async function verifyFirebaseSessionCookie(
  sessionCookie: string,
  options: VerifyFirebaseSessionCookieOptions,
): Promise<FirebaseIdTokenPayload> {
  return verifyFirebaseJwt(sessionCookie, options, {
    defaultJwksUri: FIREBASE_SESSION_COOKIE_CERTS_URI,
    issuerPrefix: "https://session.firebase.google.com/",
    label: "Firebase session cookie",
  });
}
