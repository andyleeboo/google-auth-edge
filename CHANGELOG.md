# Changelog

All notable changes to this project will be documented in this file.

## [1.1.0] - 2026-12-28

### Added

- Add `verifyFirebaseSessionCookie` and `FIREBASE_SESSION_COOKIE_CERTS_URI` for verifying Firebase Auth session cookies without a service account (closes the equivalent of `kriasoft/web-auth-library#24`).
- Add zero-dependency pure-Web-Crypto X.509 PEM certificate SPKI extraction (`importRsaPublicX509Cert`) and X.509 certificate map support in `JwksManager`.
- Add CI verification across `Bun`, `Deno`, and real Cloudflare `workerd` (via Miniflare) alongside Node.js 20, 22, and 24.
- Document Firebase session cookie verification in `README.md`, `llms.txt`, `docs/recipes.md`, and `skills/google-auth-edge/SKILL.md`.

## [1.0.0] - 2026-12-28

First stable release, validated in production Cloudflare Workers.

### Added

- Support `projectId: string | readonly string[]` in `verifyFirebaseIdToken`, binding `iss` strictly to the matched `aud` (fixes #7).
- Accept `readonly string[]` across `VerifyGoogleIdTokenOptions`, `GetAccessTokenOptions`, `GoogleAuthClientOptions`, and `AuthenticatedFetchInit`.
- Add AI-agent discovery and integration documentation: `llms.txt`, `AGENTS.md`, `context7.json`, `docs/recipes.md`, and `skills/google-auth-edge/SKILL.md`.
- Add Hono middleware and `google-auth-library` / `firebase-admin` migration tables to `README.md`.
- Ship `llms.txt` and `AGENTS.md` inside the published npm package.

## [0.1.1] - 2026-12-28

### Security

- Enforce HTTPS-only URLs (allowing `http://` on loopback hosts for local testing) for `tokenUri` and `jwksUri`.
- Add CodeQL (`security-extended`) scanning and harden the npm publish workflow for GitHub Actions OIDC Trusted Publishing with npm provenance and zero stored tokens.

### Fixed

- Preserve existing `Request` headers when calling `fetch` through `createGoogleAuthClient`.

### Chore

- Ignore `typescript` `>=7.0.0` in `.github/dependabot.yml` while `tsup` v9 DTS generation requires TypeScript 6.x.

## [0.1.0] - 2026-12-28

### Added

- Zero-dependency Web Crypto OAuth2 access token exchange (`getAccessToken`, `getAuthHeaders`) with Domain-Wide Delegation (`subject`) support.
- Google OIDC ID token minting (`getIdToken`) for Cloud Run and private Google endpoints.
- Signature and claim verification for Google Sign-In / Pub/Sub OIDC ID tokens (`verifyGoogleIdToken`) and Firebase Auth ID tokens (`verifyFirebaseIdToken`) without requiring a service account.
- Optional explicit `allowUnsignedEmulatorTokens` flag for local Firebase Auth Emulator tokens.
- Per-isolate bounded in-memory token cache (`MemoryTokenCache`), Cloudflare KV cache adapter (`createKvCache`, enforcing the 60s minimum TTL), and safe `waitUntil` background scheduling that avoids detached `Illegal invocation` crashes.
- `JwksManager` with `Cache-Control: max-age` caching, concurrent fetch coalescing, automatic key-rotation refresh, and a 10-second refresh cooldown.
- High-level `createGoogleAuthClient` with authenticated `fetch` and single automatic retry on HTTP 401.
- Dual ESM and CJS builds with TypeScript declarations and sourcemaps.
