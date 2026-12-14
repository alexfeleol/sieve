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

## Development Guidelines

- **TypeScript strict mode** is enabled (`strict: true`); avoid introducing `any` or `@ts-ignore`.
- **Theme compatibility:** follow [docs/THEME_SPEC.md](docs/THEME_SPEC.md) and [docs/THEME_GUIDELINES.md](docs/THEME_GUIDELINES.md) so UI changes work in both Light and Dark themes.
- **Security first:** never weaken SSRF protections, authentication/CSRF checks, ReDoS validation, or CSV injection sanitization.
- **Never commit real credentials, PII, or local databases** (`data/`, `.env`, `.csv`, `.enc`, `.backup`).

## Verification Checklist

Before opening a Pull Request, make sure all checks pass locally:

```bash
npm run typecheck
npm run lint
npm test
npm run build
```

## Pull Request Process

1. Create a descriptive branch from `main` (e.g., `feat/my-feature` or `fix/my-bug`).
2. Keep PRs focused and include unit/integration tests for new logic or bug fixes.
3. Fill out the Pull Request template clearly, describing what changed and how it was verified.
4. Ensure GitHub Actions CI passes without errors.
