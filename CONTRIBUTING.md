# Contributing to Sieve Security

Thank you for your interest in contributing to **Sieve Security**!

## Code of Conduct

All contributors are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md) and respect the defensive, ethical purpose of this project.

## Getting Started

1. Fork the repository and clone your fork locally:
   ```bash
   git clone https://github.com/<your-username>/sieve.git
   cd sieve
   npm ci
   ```
2. Start the development server:
   ```bash
   npm run dev
   ```
3. *(Optional)* After completing initial admin setup in the browser, load sample mock data (`@acme.corp`):
   ```bash
   npm run seed
   ```

## Architecture & Runtime Modes

Sieve Security supports **two runtime modes from the same codebase**:

1. **Self-Hosted Mode (default — `npm run dev`, `npm run build`, Docker):**
   - Express backend (`server.ts`) listening on `127.0.0.1` by default (configurable via `HOST`).
   - Single local administrator authentication (`GET /api/auth/status`, `POST /api/auth/setup`, `POST /api/auth/login` with `bcrypt` + rate limiting, `HttpOnly` cookies with `Origin` CSRF validation; `/api/auth/bypass` permanently returns `410`).
   - Atomic disk persistence (`data/sieve_db.json` with `0o700`/`0o600` permissions) and active integrations (AD/LDAPS, Microsoft Entra ID, OIDC, Remote Reset, n8n, Generic Collector, Webhooks).
2. **Static Browser-Only Mode (`VITE_STATIC_MODE=true` — `npm run build:static`, GitHub Pages):**
   - Client-only bundle deployed via [`.github/workflows/pages.yml`](.github/workflows/pages.yml) (with `VITE_BASE_PATH` for subpath hosting).
   - Zero backend calls and zero server-side data custody: all data stays strictly inside the visitor's browser (IndexedDB + `localStorage`), including AES-256-GCM encrypted backup/restore and 1-click fictional `@acme.corp` demo data.
   - **Rule for new frontend features:** whenever adding a new `/api/*` call in the UI, check `isStaticMode()` from `src/lib/runtimeMode.ts` and provide either a local browser fallback or a clear Light/Dark notice explaining that the feature requires self-hosted execution.

## Development Guidelines

- **Single source of truth for version:** update the version only in `package.json` (injected into the frontend as `__APP_VERSION__` via `vite.config.ts`).
- **Package manager & clean repo:** use `npm` (`package-lock.json`); never commit generated bundles (`dist/`, `dist-server/`) or temporary/internal files.
- **TypeScript strict mode** is enabled (`strict: true`); avoid introducing `any` or `@ts-ignore`.
- **Theme compatibility:** follow [docs/THEME_SPEC.md](docs/THEME_SPEC.md) and [docs/THEME_GUIDELINES.md](docs/THEME_GUIDELINES.md) so UI changes work in both Light and Dark themes.
- **Security first:** never weaken SSRF protections (IPv4/IPv6), authentication/CSRF checks, ReDoS validation, or CSV injection sanitization.
- **Never commit real credentials, PII, or local databases** (`data/`, `.env`, `.csv`, `.enc`, `.backup`). Always use synthetic domains (`@acme.corp`, `empresa.com.br`, `corp.local`).

## Verification Checklist

Before opening a Pull Request, make sure all checks pass locally:

```bash
npm run typecheck
npm run lint
npm test
npm run build
npm run build:static
```

## Pull Request Process

1. Create a descriptive branch from `main` (e.g., `feat/my-feature` or `fix/my-bug`).
2. Keep PRs focused and include unit/integration tests for new logic or bug fixes.
3. Fill out the Pull Request template clearly, describing what changed and how it was verified.
4. Ensure GitHub Actions CI passes without errors.
