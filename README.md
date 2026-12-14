# 🛡️ Sieve Security — Tratamento de Credenciais Vazadas

[![CI](https://github.com/alexfeleol/sieve/actions/workflows/ci.yml/badge.svg)](https://github.com/alexfeleol/sieve/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20.x-brightgreen.svg)](https://nodejs.org/)

> **Plataforma Defensiva de Tratamento de Identidades, Exposição de Credenciais e Conformidade com Padrões de Segurança.**
>
> 🌐 **Language:** **Português (BR)** | [English](README.en.md)

---

## ⚖️ Termo de Uso Ético e Isenção de Responsabilidade (Legal Disclaimer)

> **IMPORTANTE — LEIA ATENTAMENTE ANTES DE UTILIZAR ESTE SOFTWARE:**

1. **Finalidade Estritamente Defensiva:**
   O **Sieve Security** foi concebido e desenvolvido **exclusivamente** para propósitos defensivos, pesquisas acadêmicas de segurança, auditorias corporativas autorizadas e compliance com legislações de proteção de dados (como a **LGPD - Lei Geral de Proteção de Dados (Lei nº 13.709/2018)** e o **GDPR**).

2. **Proibição de Uso Malicioso ou Não Autorizado:**
   É estritamente proibido utilizar esta ferramenta para:
   - Testar, validar credenciais ou disparar requisições contra domínios, servidores, APIs ou sistemas de terceiros **sem consentimento explícito e formal por escrito** do proprietário do sistema;
   - Realizar ataques de *credential stuffing*, força bruta, exploração não autorizada ou qualquer atividade cibernética ilícita prevista na Lei nº 12.737/2012 (Lei Carolina Dieckmann) ou legislações correlatas.

3. **Isenção de Responsabilidade:**
   Os desenvolvedores e mantenedores do projeto **não se responsabilizam** pelo uso indevido, danos diretos ou indiretos, multas regulatórias ou infrações legais decorrentes da operação deste software por terceiros. O software é distribuído nos termos da **Licença MIT** no estado em que se encontra (*AS IS*), sem garantias de qualquer natureza.

---

## 💾 Arquitetura de Persistência em 3 Camadas

Por design de privacidade e resiliência operacional:
* **Camada 1 — Backend Local (`data/sieve_db.json`)**: O servidor Express persiste a base principal de forma atômica em disco (`data/sieve_db.json`, configurável via `SIEVE_DB_PATH`) com permissões restritivas (`0600`/`0700`), escrita *debounced* e *flush* seguro em `SIGTERM`/`SIGINT`.
* **Camada 2 — IndexedDB no Navegador**: Datasets de credenciais são sincronizados localmente em IndexedDB para navegação instantânea sem bloquear a thread principal.
* **Camada 3 — `localStorage` Redatado**: Apenas preferências de interface, regras e metadados de configuração (com segredos redatados) são mantidos em `localStorage`.
* **Alerta para Computadores Compartilhados**: Ao clicar em **Sair**, o Sieve limpa sessão, `localStorage` e IndexedDB. Em estações compartilhadas, recomenda-se ainda limpar os dados de navegação ao término da auditoria.
* **Backup Criptografado (AES-256-GCM / PBKDF2 600.000 iterações)**: Exportação e importação cifrada *fail-closed* via Web Crypto API (`crypto.subtle`) para portabilidade segura entre ambientes isolados (*Air-gapped*).

---

## 🛡️ Mitigações de Segurança Implementadas

* **Prevenção contra SSRF (IPv4 & IPv6 completo)**: Validação sistemática de URLs HTTP(S) e LDAP(S), bloqueando faixas privadas/loopback IPv4 (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, CGNAT `100.64.0.0/10`) e IPv6 completas (128 bits: `::1`, `::ffff:0:0/96`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, Teredo `2001::/32`, ULA `fc00::/7`, link-local `fe80::/10`, site-local `fec0::/10`, multicast `ff00::/8`), resolução DNS preventiva, revalidação de redirecionamentos *hop-by-hop* e timeouts rígidos.
* **Autenticação Local de Uso Único**: No primeiro acesso, o usuário cria localmente a conta única de Administrador (usuário + senha forte com `bcrypt`); acessos seguintes utilizam login local com rate-limiting contra força bruta e sessões com expiração (`SESSION_TTL_MS`, padrão 24h) em cookies `HttpOnly`.
* **Isolamento de Rede por Padrão**: O servidor escuta apenas em `127.0.0.1` por padrão (configurável via `HOST`), evitando exposição acidental na rede local.
* **Proteção contra ReDoS, CSV Injection e Vazamento de Segredos**: Validação heurística anti-ReDoS para expressões regulares de regras, neutralização CWE-1236 na exportação CSV, busca de senhas via `POST` (nunca em query string), e mascaramento de segredos em respostas de API e interface.

---

## 🚀 Como Executar

### Pré-requisitos
* **Node.js** >= 20.x (recomendado Node.js 22.x) e **npm** >= 10.x — ou **Docker / Docker Compose**

### Opção 1: Execução Local (Desenvolvimento)

1. Clone o repositório e instale as dependências:
```bash
git clone https://github.com/alexfeleol/sieve.git
cd sieve
npm ci
```

2. *(Opcional)* Personalize o arquivo de ambiente:
```bash
cp .env.example .env
```
Nenhuma credencial externa ou configuração de OAuth é necessária.

3. Inicie o servidor localmente:
```bash
npm run dev
```

4. Acesse `http://127.0.0.1:3000` — no **primeiro acesso**, o Sieve exibirá a tela de configuração inicial para você criar seu próprio **usuário e senha** de administrador local.

### Opção 2: Execução em Produção (Node.js)

```bash
npm ci
npm run build
npm start
```

### Opção 3: Docker Compose (Recomendado para Self-Hosting)

```bash
docker compose up -d --build
```
A aplicação ficará disponível em `http://127.0.0.1:3000` com persistência automática em `./data` e healthcheck integrado em `/api/health`.

### Opção 4: Modo Navegador Local / Hospedagem Estática (Zero Backend)

Para disponibilizar uma instância pública demonstrativa ou de uso individual sem banco de dados e **sem que nenhum dado de visitantes passe por um servidor**, compile o frontend com `VITE_STATIC_MODE=true`:

```bash
npm ci
npm run build:static
```

- **Isolamento total por visitante:** Os dados ficam exclusivamente no **IndexedDB** e **`localStorage`** do navegador da pessoa (com backup/restauração cifrada AES-256-GCM local e base demo `@acme.corp` carregável em 1 clique).
- **Deploy no GitHub Pages:** O workflow [`.github/workflows/pages.yml`](.github/workflows/pages.yml) já está pronto — basta habilitar **Settings → Pages → Source: GitHub Actions** no repositório (usa `VITE_BASE_PATH="/<repo>/"` automaticamente).
- **Escopo:** Upload CSV/JSON, Dashboard, tabela com mascaramento, busca de senha local, políticas de conformidade, Briefing Executivo (PDF) e backup cifrado funcionam 100% no navegador. Integrações ativas de rede (AD/LDAPS, Entra ID, OIDC, Reset Remoto, n8n, Coletor e Webhooks) permanecem exclusivas da execução *self-hosted* (Opções 1–3).

### 🌱 Dados de Demonstração (Opcional)

Após iniciar o servidor e concluir o cadastro inicial do administrador, você pode popular a base local com 50 credenciais fictícias (`@acme.corp`) para explorar o dashboard:
```bash
npm run seed
```

---

## 🧪 Verificação e Testes Automatizados

O projeto conta com suíte automatizada em **Vitest**, verificação estrita de tipos TypeScript (`strict: true`) e pipeline CI em [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

```bash
# Verificação de tipos TypeScript (strict)
npm run typecheck

# Linter de código
npm run lint

# Executar todos os testes unitários e de integração
npm test

# Compilar frontend (Vite) e backend (esbuild) para produção
npm run build
```

---

## 📸 Capturas de Tela

> *Capturas geradas com a base fictícia de demonstração (`npm run seed`, domínio `@acme.corp`).*

### Dashboard Executivo
![Dashboard Executivo do Sieve Security](docs/screenshots/dashboard.png)

### Tabela de Credenciais Vazadas (com mascaramento nativo)
![Tabela de Credenciais Vazadas](docs/screenshots/credentials-table.png)

### Políticas de Conformidade & Regras de Detecção
![Políticas de Conformidade de Senha](docs/screenshots/compliance-rules.png)

---

## 📋 Funcionalidades Principais

* **📊 Dashboard Executivo**: Visão holística de vazamentos, severidade de identidades, domínios mais expostos, zoom temporal por mês e timeline de incidentes.
* **🔍 Tabela de Credenciais Vazadas**: Filtros multicritério, busca segura de senhas via `POST`, exportação CSV protegida contra *Formula Injection* e mascaramento nativo.
* **⚙️ Controle de Políticas de Senha**: Regras corporativas customizáveis (comprimento, caracteres especiais, regex anti-ReDoS e regras de irrelevância).
* **⚡ Automação & Integrações**: Validação corporativa (AD/LDAPS com TLS estrito por padrão, Microsoft Entra ID, Okta/Keycloak/OIDC, API Gateway), reset remoto, n8n (Pull/Push *fail-closed*/Export) e coletor genérico de feeds CTI.
* **📑 Briefing Executivo**: Relatórios executivos prontos para impressão em PDF horizontal.
* **🔒 Criptografia e Backups**: Exportação e restauração cifrada com PBKDF2 (600.000 iterações) + AES-256-GCM.

---

## 🤝 Contribuição e Segurança

* Leia [CONTRIBUTING.md](CONTRIBUTING.md) e o [Código de Conduta](CODE_OF_CONDUCT.md) antes de abrir Pull Requests.
* Para reportar vulnerabilidades de segurança de forma responsável, siga [SECURITY.md](SECURITY.md).

## 📄 Licença

Este projeto está licenciado sob a [Licença MIT](LICENSE).
