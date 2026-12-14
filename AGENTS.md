# AGENTS.md — Diretrizes de Handoff e Engenharia (Sieve)

Este repositório é desenvolvido de forma alternada entre **AI Studio** e **Antigravity** (nunca em paralelo). Todo agente deve seguir este protocolo para manter continuidade, rastreabilidade e qualidade.

## 1. Fluxo Obrigatório de Handoff (`AI_LOG.md`)

1. **No início de toda sessão:**
   - Leia este `AGENTS.md` e o `AI_LOG.md` (seção **Estado Atual** e entradas mais recentes) antes de planejar ou alterar código.
   - Verifique `git status` e sincronize a branch com o remoto (`git pull`), quando aplicável.
   - Verifique a consistência de versão em `package.json` (e `package-lock.json`). A versão exibida em `src/App.tsx` (`__APP_VERSION__`) é injetada automaticamente pelo `vite.config.ts` a partir de `package.json`.
2. **Ao finalizar toda sessão com alterações:**
   - Atualize a seção **Estado Atual** no topo do `AI_LOG.md`.
   - Adicione uma nova entrada no topo de **Histórico de Sessões** (ordem cronológica reversa — mais recente primeiro), identificando claramente a origem (`AI Studio` ou `Antigravity`).
   - Sempre registre explicitamente:
     - **Versão:** se houve incremento em `package.json` / `package-lock.json` ou `Sem alteração (vX.Y.Z)`.
     - **Arquivos modificados:** lista completa dos arquivos criados, alterados ou removidos.
     - **Decisões / Segurança / Notas:** trade-offs, diretrizes para o próximo turno e eventuais impactos em autenticação, criptografia, proteção SSRF/XSS ou armazenamento local.
   - Seja objetivo: não cole grandes trechos de código no log.
   - Quando o histórico ultrapassar ~10 entradas, mova as entradas mais antigas para `AI_LOG_ARCHIVE.md`.

## 2. Formato Padrão de Entrada no `AI_LOG.md`

```markdown
### YYYY-MM-DD — [AI Studio | Antigravity] — Título curto
- **Objetivo:** o que estava sendo resolvido.
- **Versão:** Sem alteração (`vX.Y.Z`) | Incrementada (`vX.Y.Z` → `vX.Y.W` em `package.json` e `package-lock.json`).
- **Mudanças:** resumo objetivo do que foi implementado/alterado.
- **Arquivos modificados:**
  - `caminho/do/arquivo1`
  - `caminho/do/arquivo2`
- **Decisões / Segurança / Notas:** escolhas técnicas, impactos de segurança ou diretrizes para o próximo turno.
- **Validação:** comandos executados (`lint`, `typecheck`, `test`, `build`, `build:static`) e resultado.
- **Próximos passos:** o que falta fazer ou revisar na próxima sessão.
```

## 3. Regras Técnicas do Projeto (Sieve)

- **Dois modos de execução:**
  - **Self-Hosted (padrão):** frontend React/Vite + backend Express (`server.ts` e `server/routes/*`, `server/middleware/*`) com persistência local em JSON.
  - **Modo Navegador Local (`VITE_STATIC_MODE=true`):** bundle estático para GitHub Pages sem backend; **zero** chamadas `/api/*` permitidas, toda persistência ocorre exclusivamente no navegador (`IndexedDB` + `localStorage`).
- **Segurança:**
  - Nunca persistir segredos/tokens/senhas de integrações em `localStorage` (usar helpers de sanitização em `src/lib/offlineStorage.ts`).
  - Manter proteções contra SSRF (validação de IPs privados/IPv6), CSV injection, XSS e criptografia AES-256-GCM nos backups.
- **Check-up de Integridade antes de concluir tarefas:**
  - `npm run lint`
  - `npm run typecheck`
  - `npm test`
  - `npm run build`
  - `npm run build:static`
