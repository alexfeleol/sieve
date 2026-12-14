# 🛡️ Sieve Security — Leaked Credential Auditing & Compliance

[![CI](https://github.com/alexfeleol/sieve/actions/workflows/ci.yml/badge.svg)](https://github.com/alexfeleol/sieve/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20.x-brightgreen.svg)](https://nodejs.org/)

> **Defensive self-hosted platform for auditing leaked credentials, corporate identity exposure, and password compliance policies.**
>
> 🌐 **Language:** [Português (BR)](README.md) | **English**

---

## ⚖️ Ethical Use & Legal Disclaimer

> **IMPORTANT — READ CAREFULLY BEFORE USING THIS SOFTWARE:**

1. **Strictly Defensive Purpose:**
   **Sieve Security** is designed exclusively for defensive security operations, authorized corporate audits, academic research, and data protection compliance (**LGPD**, **GDPR**, etc.).
2. **Prohibition of Malicious or Unauthorized Use:**
   You must NOT use this tool to test credentials or send requests against third-party domains, servers, APIs, or systems without explicit written authorization, nor perform credential stuffing, brute-force attacks, or any unlawful activity.
3. **Limitation of Liability:**
   Maintainers and contributors assume no liability for misuse, damages, or legal infractions resulting from third-party operation. Distributed under the **MIT License** (*AS IS*).

---

## 💾 3-Layer Local-First Persistence

* **Layer 1 — Local Backend (`data/sieve_db.json`)**: Express persists the primary database atomically to disk (configurable via `SIEVE_DB_PATH`) with restrictive POSIX permissions (`0600`/`0700`), debounced writes, and graceful flush on `SIGTERM`/`SIGINT`.
* **Layer 2 — Browser IndexedDB**: Large credential datasets sync to IndexedDB for fast client-side filtering without blocking the main thread.
* **Layer 3 — Redacted `localStorage`**: Only UI preferences, rules, and redacted metadata are stored in `localStorage`.
* **Encrypted Backups**: Fail-closed AES-256-GCM + PBKDF2 (600,000 iterations) encrypted export/import via Web Crypto API for air-gapped portability.

---

## 🛡️ Built-In Security Hardening

* **Full IPv4 & IPv6 SSRF Protection**: Blocks private/loopback/CGNAT/ULA/NAT64/Teredo/6to4/link-local ranges, performs DNS pre-resolution, validates redirects hop-by-hop, and enforces strict timeouts.
* **Single-Admin Local Authentication**: First-run setup creates your local administrator username and strong `bcrypt`-hashed password; subsequent logins enforce IP + account rate limiting and expiring `HttpOnly` session cookies with `Origin` CSRF validation.
* **Localhost-Only Default Bind**: Listens on `127.0.0.1` by default (configurable via `HOST`) to avoid accidental LAN exposure.
* **ReDoS, CSV Injection & Secret Protection**: Heuristic anti-ReDoS regex validation, CWE-1236 formula injection neutralization on CSV export, `POST`-only password search, and secret masking across API responses and UI.

---

## 🚀 Quick Start

### Option 1: Local Development

```bash
git clone https://github.com/alexfeleol/sieve.git
cd sieve
npm ci
cp .env.example .env   # optional
npm run dev
```

Open `http://127.0.0.1:3000` to create your local administrator account on first launch.

### Option 2: Production Build (Node.js)

```bash
npm ci
npm run build
npm start
```

### Option 3: Docker Compose (Recommended for Self-Hosting)

```bash
docker compose up -d --build
```

Available at `http://127.0.0.1:3000` with persistent storage in `./data` and built-in `/api/health` healthcheck.

### Option 4: Static Browser-Only Mode (Zero Backend / GitHub Pages)

To host a public or single-browser edition with **zero server-side data custody** (all data stays strictly inside each visitor's IndexedDB & `localStorage`), build with `VITE_STATIC_MODE=true`:

```bash
npm ci
npm run build:static
```

- **Per-visitor browser isolation:** No database, accounts, or backend server required — includes 1-click fictional `@acme.corp` demo data and client-side AES-256-GCM encrypted backup/restore.
- **GitHub Pages ready:** Enable **Settings → Pages → Source: GitHub Actions** to deploy automatically via [`.github/workflows/pages.yml`](.github/workflows/pages.yml) (automatically sets `VITE_BASE_PATH="/<repo>/"`).
- **Scope:** CSV/JSON ingestion, Executive Dashboard, masked table, local password search, compliance rules, PDF Executive Briefing, and encrypted backups run 100% in the browser. Active network integrations (AD/LDAPS, Entra ID, OIDC, Remote Reset, n8n, Collector, Webhooks) require self-hosted execution (Options 1–3).

### 🌱 Demo Data (Optional)

After completing initial admin setup in the browser, load 50 mock credentials (`@acme.corp`):
```bash
npm run seed
```

---

## 📸 Screenshots

> *Captured using the built-in mock demo dataset (`npm run seed`, `@acme.corp`).*

### Executive Dashboard
![Sieve Security Executive Dashboard](docs/screenshots/dashboard.png)

### Leaked Credentials Table (with native password masking)
![Leaked Credentials Table](docs/screenshots/credentials-table.png)

### Password Compliance & Detection Rules
![Password Compliance Rules](docs/screenshots/compliance-rules.png)

---

## 🧪 Verification & Tests

```bash
npm run typecheck
npm run lint
npm test
npm run build
```

---

## 🤝 Contributing & Security

* See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening Pull Requests.
* To report a security vulnerability privately, follow [SECURITY.md](SECURITY.md).

## 📄 License

Licensed under the [MIT License](LICENSE).
