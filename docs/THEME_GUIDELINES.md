# Diretrizes Arquiteturais de Temas (Dark / Light) - Sieve

Este documento registra a causa raiz e as diretrizes definitivas para prevenção de regressões de tema (especialmente no modal **Ficha de Vazamento Detalhada (Sieve DB)**).

## 1. Causa Raiz do Problema
No **Tailwind CSS v4** (`@tailwindcss/vite`), a diretiva `@import "tailwindcss";` utiliza por padrão a preferência de sistema do navegador (`@media (prefers-color-scheme: dark)`).
Quando o sistema operacional ou navegador do usuário está em modo escuro:
1. Todas as classes com prefixo `dark:` (ex: `dark:bg-[#121216]`, `dark:bg-[#0E0E11]`) são avaliadas como ativas.
2. Como o aplicativo Sieve alterna o tema através de uma classe CSS (`theme-light`), o Tailwind v4 não percebia a mudança de tema caso não existisse a definição `@custom-variant dark (&:where(.dark, .dark *));`.
3. Adicionalmente, classes CSS globais que tentavam sobrescrever `.bg-[#121216]` não tinham efeito sobre elementos com a classe compilada `dark:bg-[#121216]` devido ao nome de classe gerado no DOM.

## 2. Soluções Implementadas Definitivamente
1. **Configuração Explícita do seletor `dark:` no Tailwind v4**:
   Em `src/index.css`:
   ```css
   @custom-variant dark (&:where(.dark, .dark *));
   ```
   Isso desvincula o `dark:` do `@media (prefers-color-scheme: dark)` do navegador e vincula estritamente à presença da classe `.dark` no elemento raiz (`<html>`).

2. **Sincronização no `App.tsx`**:
   O hook `useEffect` em `src/App.tsx` sincroniza ambas as classes:
   - Modo Claro: `root.classList.add('theme-light'); root.classList.remove('dark');`
   - Modo Escuro: `root.classList.remove('theme-light'); root.classList.add('dark');`

3. **Sobrescrevibilidade Imutável no `src/index.css`**:
   Regras estruturais com alta especificidade e `!important` para o modal `#credential-details-overlay`:
   - Modal background: `#ffffff !important`
   - Overlay backdrop: `rgba(15, 23, 42, 0.5) !important`
   - Cards de atributos no grid (`.theme-light #credential-details-overlay .grid > div`): `#f8fafc !important`
   - Card da Nota de CTI: `#f0fdfa !important`
   - Campo textarea: `#ffffff !important` com texto `#0f172a !important`
   - Tipografia de valores: `#1e293b !important`
   - Rótulos descritivos: `#64748b !important`
   - Botão fechar: `#f1f5f9 !important`

## 3. Regra de Ouro para Novos Componentes e Modais
Ao criar novos cards, modais ou drawers:
- Sempre teste a visualização alternando entre os temas Light e Dark em Configurações.
- Não utilize classes de fundo escuro hardcoded (ex: `bg-[#0E0E11]`) sem declarar a variante clara `bg-white` ou `bg-zinc-50`.
- Mantenha seletores estruturais em `src/index.css` para componentes críticos.
