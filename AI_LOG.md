# AI_LOG.md — Registro de Handoff (AI Studio ↔ Antigravity)

## Estado Atual
- **Última atualização:** 2026-12-22 (Antigravity)
- **Versão atual:** `v1.0.59` (`package.json`, `package-lock.json` e `__APP_VERSION__` via `vite.config.ts` em `src/App.tsx`)
- **Branch atual:** `security/cve-20261222` (PR para `main`)
- **Resumo do momento:** Remediado o alerta moderado `CVE-2026-137201` (`GHSA-rfgr-cjwv-66j6`) em `semver` (`6.3.1` → `6.3.2`) via `npm audit fix` em `package-lock.json`, zerando todas as vulnerabilidades do repositório.
- **Próximo passo imediato:** Avaliar evolução dos demais módulos de integração ou inclusão opcional de fluxo assistido/manual (status intermediário "Reset Solicitado") caso o usuário deseje rastrear sistemas sem API/automação; e, no médio prazo, migração opcional de `data/sieve_db.json` para SQLite se a base ultrapassar ~250k credenciais.
- **Alertas / Bloqueios:** Nenhum bloqueio ativo. Todos os checks (`lint`, `typecheck`, `test`, `build`, `build:static`, `npm audit`) aprovados (40 suites / 354 testes, 0 vulnerabilidades).

---

## Histórico de Sessões

### 2026-12-22 — Antigravity — Remediação de CVE em `semver` (`CVE-2026-137201`)
- **Objetivo:** Eliminar o alerta moderado `CVE-2026-137201` (`GHSA-rfgr-cjwv-66j6`, ReDoS em range parsing) em `semver@6.3.1` no `package-lock.json`.
- **Versão:** Sem alteração (`v1.0.59` — atualização exclusivamente em `package-lock.json`).
- **Mudanças:** Executado `npm audit fix`, atualizando `semver` (`6.3.1` → `6.3.2`) em `package-lock.json`.
- **Arquivos modificados:**
  - `package-lock.json`
  - `AI_LOG.md`
- **Decisões / Segurança / Notas:** Atualização `patch` em dependência transitiva sem alteração em código de aplicação, autenticação, criptografia ou modo estático.
- **Validação:** `npm run lint` (0 erros), `npm run typecheck` (OK), `npm test` (40 suites / 354 testes aprovados), `npm run build` (OK), `npm run build:static` (OK) e `npm audit` (0 vulnerabilidades).
- **Próximos passos:** Nenhuma pendência de segurança ativa.

### 2026-12-15 — AI Studio — Perfis de Reset por Domínio para Sistemas Web (Sem SSO/AD) + HTTP POST/PUT/PATCH
- **Objetivo:** Permitir que operadores resetem credenciais vazadas de sistemas web com base própria (sem SSO com AD/LDAP) diretamente pelo mecanismo de Reset Forçado da Seção 2, mantendo o projeto 100% open-source, self-hosted e compatível com o Modo Navegador Local.
- **Versão:** Incrementada (`v1.0.58` → `v1.0.59` em `package.json` e `package-lock.json`; refletida automaticamente via `__APP_VERSION__`).
- **Mudanças:**
  - **Modelo e utilitários compartilhados (`src/types.ts`, `src/lib/defaults.ts`, `src/lib/resetProfiles.ts`):** Adicionados `DomainResetProfile`, `HttpResetMethod` (`GET`/`POST`/`PUT`/`PATCH`), `ResetProfilePreset`, `domainProfiles` e `fallbackToDefaultOnNoDomainMatch` em `ResetApiConfig`. Criado `src/lib/resetProfiles.ts` com 4 presets genéricos (`custom_rest`, `forgot_password`, `scim_2`, `webhook_orchestrator`), matcher de domínios exatos e wildcards (`*.dominio.tld`) sem regex suscetível a ReDoS (exato vence wildcard; sufixo mais específico vence), `renderSafeUrlTemplate` com invariância de origem e bloqueio de path traversal, e `evaluateHttpResetSuccess` com suporte a múltiplos códigos HTTP (`200,202,204`, `2xx`) e caminhos JSON aninhados.
  - **Backend de roteamento, teste por perfil e mascaramento (`server/routes/integrations.ts`, `server/security.ts`, `src/lib/offlineStorage.ts`):** `pickAllowedResetConfig` sanitiza até 100 perfis e preserva headers sensíveis mascarados por `id`; `redactResetConfigSecrets` e `sanitizeResetConfigForStorage` protegem tokens dentro de `domainProfiles`; `POST /api/tester/test-reset-connection` agora aceita `testProfile` para diagnóstico individual; `POST /api/tester/run-reset` roteia cada credencial pelo domínio da URL para o perfil correspondente (ou `profileId` explícito), respeita `fallbackToDefaultOnNoDomainMatch` em modo fail-closed e executa `GET`/`POST`/`PUT`/`PATCH` com validação SSRF (`isSafeUrl` + `safeFetch`).
  - **UI de Perfis por Domínio (`src/components/DomainResetProfilesPanel.tsx`, `src/components/TesterSetup.tsx`, `src/components/HeadersEditor.tsx`, `src/App.tsx`):** Criado painel modular na Seção 2 com adição rápida via presets, edição/expansão por perfil, teste de conectividade individual, controle de política de fallback, simulador local de roteamento por URL e conformidade completa com os temas Light e Dark (`docs/THEME_SPEC.md`). `App.tsx` sincroniza o `resetApiConfig` mascarado retornado pelo servidor e exibe resumo de roteamento parcial/sem confirmação após `run-reset`.
  - **Testes automatizados (`src/lib/resetProfiles.test.ts`):** Adicionada suíte cobrindo parsing/matching de domínios, invariância de origem e bloqueio de path traversal em URLs, avaliação de sucesso HTTP/JSON, mascaramento/preservação de segredos e E2E real com servidor HTTP local testando `PATCH` por perfil, `testProfile` e `fallbackToDefaultOnNoDomainMatch=false`.
- **Arquivos modificados:**
  - `AI_LOG.md`
  - `package.json`
  - `package-lock.json`
  - `server/routes/integrations.ts`
  - `server/security.ts`
  - `src/App.tsx`
  - `src/components/DomainResetProfilesPanel.tsx` (criado)
  - `src/components/HeadersEditor.tsx`
  - `src/components/TesterSetup.tsx`
  - `src/lib/defaults.ts`
  - `src/lib/offlineStorage.ts`
  - `src/lib/resetProfiles.ts` (criado)
  - `src/lib/resetProfiles.test.ts` (criado)
  - `src/types.ts`
- **Decisões / Segurança / Notas:**
  - A `credential.url` vinda do vazamento é usada **somente** para extrair o hostname de roteamento, nunca como destino HTTP direto. Apenas endpoints previamente cadastrados pelo admin nos perfis são acionados, sempre validados por `isSafeUrl` + `safeFetch`.
  - `domainProfiles` começa vazio (`[]`) e usa apenas exemplos fictícios nos presets, mantendo o repositório open-source limpo e sem dependência da versão hospedada.
  - O modo estático (`VITE_STATIC_MODE=true`) segue com zero chamadas `/api/*`.
- **Validação:** `npm run lint` (0 erros), `npm run typecheck` (OK), `npm test` (40 suites / 354 testes aprovados), `npm run build` (OK) e `npm run build:static` (OK).
- **Próximos passos:** Continuar a evolução das demais integrações ou adicionar fluxo assistido/manual para sistemas sem API, conforme prioridade do usuário.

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
