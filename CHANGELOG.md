# Changelog

All notable changes to this project will be documented in this file.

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
