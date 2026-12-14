# SIEVE CTI — Diretriz de Design e Especificação de Temas (THEME_SPEC)

> **REGRA CRÍTICA DE DESENVOLVIMENTO:**
> Nunca utilize classes de cores escuras fixas/hardcoded (ex: `bg-[#0E0E11]`, `bg-[#121216]`, `bg-[#08080A]`, `text-zinc-200`) sem o prefixo `dark:`. Todo componente, modal, card ou formulário DEVE funcionar perfeitamente tanto no **Tema Light** quanto no **Tema Dark**.

---

## 1. Princípios Gerais da Interface

O Sieve CTI possui dois temas suportados:
1. **Modo Claro (Executive Light)**: Voltado para executivos, compliance, geração de relatórios e uso corporativo com alta legibilidade diurna.
   - Superfície principal do modal / dialog: `bg-white`
   - Superfície secundária (cards de detalhes, inputs, áreas aninhadas): `bg-zinc-50`
   - Bordas: `border-zinc-200`
   - Tipografia primária: `text-zinc-900`
   - Tipografia secundária / metadados: `text-zinc-600` ou `text-zinc-700`
   - Destaque CTI / Ameaças: `bg-cyan-50/70 border-cyan-200 text-cyan-800`
   - Senhas / Alertas: `text-amber-600 font-bold`

2. **Modo Escuro (Cyber Threat Dark)**: Voltado para analistas de SOC/CTI em ambiente tático.
   - Superfície principal: `dark:bg-[#0E0E11]`
   - Superfície secundária: `dark:bg-[#121216]`
   - Bordas: `dark:border-zinc-800`
   - Tipografia primária: `dark:text-zinc-100`
   - Tipografia secundária: `dark:text-zinc-400`
   - Destaque CTI: `dark:bg-[#121217] dark:border-cyan-800/50 dark:text-cyan-300`
   - Senhas / Alertas: `dark:text-yellow-400 font-bold`

---

## 2. Padrão Obrigatório para Modais e Overlays

Ao criar ou editar qualquer janela modal (como **Ficha de Vazamento Detalhada**, **Inspeção de Payload**, **Configuração de API**, **Modal de Confirmação**):

### Backdrop / Overlay
```tsx
<div id="..." className="fixed inset-0 bg-black/60 dark:bg-black/85 z-50 flex items-center justify-center p-4 backdrop-blur-sm overflow-y-auto">
```

### Container do Modal
```tsx
<div className="w-full max-w-4xl bg-white dark:bg-[#0E0E11] border border-zinc-200 dark:border-zinc-800 rounded-xl shadow-2xl p-6">
```

### Cabeçalho
```tsx
<div className="flex items-center justify-between border-b border-zinc-200 dark:border-zinc-800/80 pb-3 mb-4">
  <h3 className="text-sm font-mono uppercase tracking-widest font-bold text-zinc-900 dark:text-zinc-100">
    Título do Modal
  </h3>
  <button className="text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-white bg-zinc-100 dark:bg-[#141418] border border-zinc-300 dark:border-zinc-800 rounded-lg">
    Fechar
  </button>
</div>
```

### Cards Internos de Detalhes
```tsx
<div className="bg-zinc-50 dark:bg-[#121216] border border-zinc-200 dark:border-zinc-800/50 p-3 rounded-lg shadow-sm">
  <span className="text-[10px] text-zinc-500 dark:text-zinc-400 font-mono block uppercase">Rótulo</span>
  <span className="font-mono text-zinc-900 dark:text-zinc-100 break-all text-sm font-bold">Valor</span>
</div>
```

### Inputs e Textareas
```tsx
<textarea className="w-full bg-white dark:bg-[#08080A] border border-zinc-300 dark:border-zinc-800 focus:border-cyan-500 rounded-lg p-3 text-xs text-zinc-900 dark:text-zinc-200 placeholder-zinc-400 dark:placeholder-zinc-600 focus:outline-none shadow-inner" />
```

---

## 3. Salvaguarda no `src/index.css`

Além das classes do Tailwind, o arquivo `src/index.css` contém regras com especificidade reforçada para a classe `.theme-light`:
- `#credential-details-overlay`
- `[aria-label="Ficha de Vazamento Detalhada"]`
- Fallback para `.bg-[#0E0E11]`, `.bg-[#121216]`, `.bg-[#121217]`, `.bg-[#08080A]` quando renderizados sob `.theme-light`.

---

## 4. Checklist Pré-Merge / Pré-Entrega
- [ ] O modal foi testado com `theme = 'light'`?
- [ ] Algum texto ficou branco sobre fundo claro ou preto sobre fundo escuro?
- [ ] Os botões de ação e cancelamento possuem contraste adequado nos dois temas?
- [ ] O campo de Nota de CTI mantém alta legibilidade e foco visível?
