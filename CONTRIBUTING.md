# Contributing

Thank you for contributing to `google-auth-edge`.

## Runtime Rule

Keep runtime code in `src/` strictly zero-dependency and Web-API-only:

- Do not import `node:*` built-in modules.
- Do not use `Buffer` or `process.env`.
- Use `crypto.subtle`, `fetch`, `TextEncoder`, `TextDecoder`, `AbortController`, and `URLSearchParams`.

## Development

```bash
npm install
npm run check
```

`npm run check` runs TypeScript type checking, Vitest tests, and the dual ESM/CJS build.

## Pull Requests

- Add focused tests under `test/` for every bug fix or feature.
- Keep public types strict and exported from `src/index.ts`.
- Never commit real service account keys, JWTs, or OAuth tokens.
