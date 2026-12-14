# AI_LOG.md — Registro de Handoff (AI Studio ↔ Antigravity)

## Estado Atual
- **Última atualização:** 2026-12-14 (Antigravity)
- **Versão atual:** `v1.0.58` (`package.json`, `package-lock.json` e `__APP_VERSION__` via `vite.config.ts` em `src/App.tsx`)
- **Branch atual:** `main`
- **Resumo do momento:** Entregues as melhorias de escalabilidade de curto prazo (suporte até ~150k–200k credenciais): paginação server-side em `/api/credentials?page=&limit=2000` no `App.tsx`/`CredentialsTable.tsx`, restauração chunked de backups acima de 5.000 registros (`/api/database/restore/init`, `/chunk`, `/commit`) contornando o teto de 50 MB do body parser, e cálculo assíncrono de `calculateDashboardStats` via Web Worker (`src/workers/statsWorker.ts`) no Modo Navegador Local. Também corrigida a race condition de restauração em IndexedDB no modo estático e inicializado o protocolo de handoff (`AGENTS.md` + `AI_LOG.md`).
- **Próximo passo imediato:** Para escalar além de ~250k–500k credenciais (médio prazo), avaliar migração da persistência self-hosted de `data/sieve_db.json` para SQLite com índices em `email`, `username`, `source`, `complianceStatus` e `ownerEmail`.
- **Alertas / Bloqueios:** Nenhum bloqueio ativo. Todos os checks (`lint`, `typecheck`, `test`, `build`, `build:static`) aprovados (39 suites / 346 testes).

---

## Histórico de Sessões

### 2026-12-14 — Antigravity — Escala curto prazo (paginação server-side, chunked restore e Web Worker) + fixes modo estático
- **Objetivo:** Atacar os gargalos de escala identificados no teste de carga (paginação server-side, restauração de backups > 50 MB e stats em Web Worker no modo estático), corrigir falhas silenciosas da auditoria anterior e configurar o handoff (`AGENTS.md` / `AI_LOG.md`).
- **Versão:** Incrementada (`v1.0.57` → `v1.0.58` em `package.json` e `package-lock.json`; refletida automaticamente em `src/App.tsx` via `__APP_VERSION__`).
- **Mudanças:**
  - **Paginação server-side (`App.tsx` + `CredentialsTable.tsx`):** `loadApplicationState` passa a buscar `/api/credentials?page=1&limit=2000` (evitando timeout de 8s em bases grandes); `CredentialsTable` exibe controles de navegação entre lotes do servidor (`← Lote Anterior` / `Próximo Lote →`) e encaminha filtros (`search`, `source`, `status`, `compliance`) com debounce de 250ms quando `serverTotal > serverPageSize`. `leakSources` combina fontes de `stats.sources` com as credenciais carregadas.
  - **Restauração chunked de backups (`server.ts`, `server/routes/backup.ts`, `src/components/SettingsPage.tsx`):** Adicionados endpoints `POST /api/database/restore/init`, `/chunk` e `/commit` com sessões temporárias vinculadas ao usuário admin (TTL 10 min, limite de 10 sessões concorrentes), compartilhando validação SSRF (`isSafeUrl`), filtros de regex seguro e proteção `isMasterAdmin` para `db.users`. `SettingsPage.tsx` divide automaticamente restores com > 5.000 credenciais em lotes de 5.000 com progresso na UI, mantendo `POST /api/database/restore` single-shot para backups menores.
  - **Web Worker de estatísticas no Modo Estático (`src/workers/statsWorker.ts`, `src/lib/statsWorkerClient.ts`, `src/App.tsx`):** Offload de `calculateDashboardStats` para Web Worker em datasets `>= 500` credenciais, com fallback síncrono transparente em ambientes sem `Worker` (jsdom/SSR) e proteção contra resultados fora de ordem (`statsCalcSeqRef`).
  - **Fixes do Modo Estático (`src/lib/offlineStorage.ts`, `src/components/SettingsPage.tsx`, `src/App.tsx`):** Adicionada `saveOfflineCredentialsAsync` (gravação direta em IndexedDB sem debounce de 50ms) e `await restoreLocalBackupSnapshot(...)` nos fluxos legado e criptografado; `handleLoadDemoData` reativa regras caso todas estejam desabilitadas.
  - **Handoff & Testes:** Criados `AGENTS.md`, `AI_LOG.md` e `src/lib/scalabilityFeatures.test.ts`; atualizados `src/lib/staticMode.test.tsx` e `src/App.test.tsx`.
- **Arquivos modificados:**
  - `AGENTS.md` (criado)
  - `AI_LOG.md` (criado)
  - `package.json`
  - `package-lock.json`
  - `server.ts`
  - `server/routes/backup.ts`
  - `src/App.tsx`
  - `src/App.test.tsx`
  - `src/components/CredentialsTable.tsx`
  - `src/components/SettingsPage.tsx`
  - `src/lib/offlineStorage.ts`
  - `src/lib/staticMode.test.tsx`
  - `src/lib/statsWorkerClient.ts` (criado)
  - `src/lib/scalabilityFeatures.test.ts` (criado)
  - `src/workers/statsWorker.ts` (criado)
- **Decisões / Segurança / Notas:**
  - Sem Firestore neste projeto (persistência self-hosted em JSON local no Express e IndexedDB/localStorage no modo estático).
  - Endpoints `/api/database/restore/*` exigem `requireAuth` + `requireAdmin`, validam URLs contra SSRF no `/init`, isolam sessões por `userId` e preservam a restrição de `isMasterAdmin` para sobrescrita de `db.users`.
  - O modo estático permanece com **zero** chamadas `/api/*` e com o Web Worker empacotado localmente em `dist/assets/statsWorker-*.js`.
- **Validação:** `npm run lint` (0 erros), `npm run typecheck` (OK), `npm test` (39 suites / 346 testes aprovados), `npm run build` (OK) e `npm run build:static` (OK).
- **Próximos passos:** No próximo ciclo, se houver demanda acima de 250k credenciais, planejar migração de `sieve_db.json` para SQLite.
