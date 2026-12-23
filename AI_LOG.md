# AI_LOG.md — Registro de Handoff (AI Studio ↔ Antigravity)

## Estado Atual
- **Última atualização:** 2026-12-23 (Antigravity)
- **Versão atual:** `v1.0.60` (`package.json`, `package-lock.json` e `__APP_VERSION__` via `vite.config.ts` em `src/App.tsx`)
- **Branch atual:** `main`
- **Resumo do momento:** Remediado o alerta High do Dependabot `#2` (`CVE-2026-144776` em `es-toolkit`, atualizado `1.47.1` → `1.54.0` em `package-lock.json`) e sincronizado `Estado Atual` para a branch `main`.
- **Próximo passo imediato:** Repositório 100% em dia no GitHub (`0` PRs abertos, `0` Issues abertas, `0` vulnerabilidades).
- **Alertas / Bloqueios:** Nenhum bloqueio ativo. Todos os checks (`lint`, `typecheck`, `test`, `build`, `build:static`, `npm audit`) aprovados (40 suites / 354 testes, 0 vulnerabilidades).

---

## Histórico de Sessões

### 2026-12-23 — Antigravity — Remediação de CVE High em `es-toolkit` (`CVE-2026-144776`, Dependabot #2)
- **Objetivo:** Eliminar o alerta High do Dependabot `#2` (`CVE-2026-144776`, code injection em `es-toolkit` `compat` `template` `< 1.53.1`) em `package-lock.json` e corrigir `Branch atual` em `AI_LOG.md`.
- **Versão:** Sem alteração (`v1.0.60` — atualização exclusivamente em `package-lock.json`).
- **Mudanças:** Executado `npm audit fix`, atualizando `es-toolkit` (`1.47.1` → `1.54.0`) em `package-lock.json`; atualizado `Estado Atual` em `AI_LOG.md` para refletir `main`.
- **Arquivos modificados:**
  - `package-lock.json`
  - `AI_LOG.md`
- **Decisões / Segurança / Notas:** Atualização `minor` estritamente em lockfile de dependência transitiva, sem alteração em código de aplicação, autenticação, criptografia, proteção SSRF/XSS ou modo estático (`VITE_STATIC_MODE=true`).
- **Validação:** `npm run lint` (0 erros), `npm run typecheck` (OK), `npm test` (40 suites / 354 testes aprovados), `npm run build` (OK), `npm run build:static` (OK) e `npm audit` (0 vulnerabilidades).
- **Próximos passos:** Nenhuma pendência ativa.

### 2026-12-22 — Antigravity — Modularização de Componentes React (Issue #1 / IMP-11 — Fase 2)
- **Objetivo:** Concluir a Fase 2 da Issue `#1` (`IMP-11`), extraindo modais e painéis coesos de `CredentialsTable.tsx`, `TesterSetup.tsx` e `SettingsPage.tsx` com zero regressões comportamentais.
- **Versão:** Incrementada (`v1.0.59` → `v1.0.60` em `package.json` e `package-lock.json`; refletida automaticamente via `__APP_VERSION__`).
- **Mudanças:**
  - `CredentialsTable.tsx` (`3.119` → `2.748` linhas): extraídos `ApiResponseInspectorModal`, `ConfirmActionModal` e `CredentialDetailsModal` para `src/components/credentials/CredentialModals.tsx`.
  - `TesterSetup.tsx` (`2.282` → `2.008` linhas): extraídos a Seção 4 (Coleta Automática via API Externa) para `src/components/tester/ExternalCollectorSection.tsx` e o Guia de Integrações Corporativas para `src/components/tester/IntegrationSecurityGuide.tsx`.
  - `SettingsPage.tsx` (`1.749` → `1.592` linhas): extraídos o Bloco 1 (Domínios Corporativos Legítimos) para `src/components/settings/OrganizationDomainsSection.tsx` e o modal de confirmação de limpeza local para `src/components/settings/ClearStorageConfirmModal.tsx`.
- **Arquivos modificados:**
  - `src/components/credentials/CredentialModals.tsx` (criado)
  - `src/components/tester/ExternalCollectorSection.tsx` (criado)
  - `src/components/tester/IntegrationSecurityGuide.tsx` (criado)
  - `src/components/settings/OrganizationDomainsSection.tsx` (criado)
  - `src/components/settings/ClearStorageConfirmModal.tsx` (criado)
  - `src/components/CredentialsTable.tsx`
  - `src/components/TesterSetup.tsx`
  - `src/components/SettingsPage.tsx`
  - `package.json`
  - `package-lock.json`
  - `AI_LOG.md`
- **Decisões / Segurança / Notas:** Extração estritamente estrutural preservando todos os atributos WAI-ARIA, fluxos de máscara/revelação de senha, modo estático (`VITE_STATIC_MODE=true`) e zero novos warnings de lint.
- **Validação:** `npm run lint` (0 erros), `npm run typecheck` (OK), `npm test` (40 suites / 354 testes aprovados), `npm run build` (OK), `npm run build:static` (OK).
- **Próximos passos:** Nenhuma pendência ativa no GitHub.

### 2026-12-22 — Antigravity — Consolidação de Dependências (Vite 8 + Dependabot) & GitHub Actions
- **Objetivo:** Consolidar e validar os PRs abertos do Dependabot (`#12`, `#20`–`#30`, `#32`) em `main` sem conflitos de lockfile, resolvendo a incompatibilidade de `manualChunks` do Vite 8/Rolldown.
- **Versão:** Sem alteração (`v1.0.59` — atualização de dependências e configuração de build).
- **Mudanças:**
  - Mergeados PRs `#20`–`#24` (GitHub Actions: `checkout@v7`, `setup-node@v7`, `configure-pages@v6`, `upload-pages-artifact@v5`, `deploy-pages@v5`).
  - Atualizados `vite` (`^6.4.6` → `^8.4.4`, resolvendo `8.4.5`), `@vitejs/plugin-react` (`^5.2.0` → `^6.3.1`), `motion` (`^12.43.0` → `^15.0.3`), `jsdom` (`^29.1.1` → `^31.3.0`), `lucide-react` (`^1.91.0` → `^1.94.0`), `eslint` (`^10.16.0` → `^10.17.0`), `@types/react` (`^19.3.3` → `^19.3.4`) e `typescript-eslint` (`^8.74.0` → `^8.76.0`).
  - `vite.config.ts`: convertido `build.rollupOptions.output.manualChunks` de objeto para função `(id) => ...` para compatibilidade com Vite 8 / Rolldown.
  - Mantidos `express@4` (PR `#13` fechado — breaking changes do Express 5) e `typescript@5.8` (PR `#31` fechado — breaking changes do TypeScript 7 com ecossistema ESLint).
- **Arquivos modificados:**
  - `package.json`
  - `package-lock.json`
  - `vite.config.ts`
  - `AI_LOG.md`
- **Decisões / Segurança / Notas:** `npm audit` com 0 vulnerabilidades; build de produção ~11x mais rápido com Vite 8/Rolldown (`1.63s` e `989ms` no modo estático); zero regressões de segurança ou modo estático.
- **Validação:** `npm run lint` (0 erros), `npm run typecheck` (OK), `npm test` (40 suites / 354 testes aprovados), `npm run build` (OK), `npm run build:static` (OK) e `npm audit` (0 vulnerabilidades).
- **Próximos passos:** Executar a Fase 2 da Issue #1 (extração modular de componentes React grandes).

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
