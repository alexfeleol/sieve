// @vitest-environment jsdom
import React from 'react';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import RulesConfig from './RulesConfig';
import { ComplianceRule, IrrelevantRule } from '../types';

describe('RulesConfig component', () => {
  afterEach(() => {
    cleanup();
  });

  const sampleRules: ComplianceRule[] = [
    { id: 'r1', name: 'Mínimo 8', description: 'Desc', type: 'min_length', value: '8', enabled: true },
  ];

  const sampleIrrelevant: IrrelevantRule[] = [
    { id: 'ir1', name: 'Sandbox', description: 'Ignore sandbox', type: 'email_contains', value: 'sandbox', enabled: false },
  ];

  it('renders accessible role="switch" toggles and invokes update callbacks', () => {
    const onUpdateRule = vi.fn();
    const onUpdateIrrelevantRule = vi.fn();

    render(
      <RulesConfig
        rules={sampleRules}
        onUpdateRule={onUpdateRule}
        onCreateRule={vi.fn()}
        onDeleteRule={vi.fn()}
        irrelevantRules={sampleIrrelevant}
        onUpdateIrrelevantRule={onUpdateIrrelevantRule}
        onCreateIrrelevantRule={vi.fn()}
        onDeleteIrrelevantRule={vi.fn()}
      />
    );

    const switches = screen.getAllByRole('switch');
    expect(switches.length).toBe(2);
    expect(switches[0].getAttribute('aria-checked')).toBe('true');
    expect(switches[1].getAttribute('aria-checked')).toBe('false');

    fireEvent.click(switches[0]);
    expect(onUpdateRule).toHaveBeenCalledWith({ ...sampleRules[0], enabled: false });

    fireEvent.click(switches[1]);
    expect(onUpdateIrrelevantRule).toHaveBeenCalledWith({ ...sampleIrrelevant[0], enabled: true });
  });

  it('blocks unsafe ReDoS regex creation and shows alert feedback', () => {
    const onCreateRule = vi.fn();
    render(
      <RulesConfig
        rules={sampleRules}
        onUpdateRule={vi.fn()}
        onCreateRule={onCreateRule}
        onDeleteRule={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Abrir formulário de nova regra customizada/i }));
    const selects = screen.getAllByRole('combobox');
    fireEvent.change(selects[0], { target: { value: 'regex_match' } });

    const nameInput = screen.getByLabelText(/Nome Curto da Regra/i);
    const valueInput = screen.getByLabelText(/Parâmetros ou Valores de Verificação da Regra/i);
    fireEvent.change(nameInput, { target: { value: 'Bad Regex' } });
    fireEvent.change(valueInput, { target: { value: '(a+)+$' } });

    fireEvent.click(screen.getByRole('button', { name: /Ativar Regra/i }));

    expect(onCreateRule).not.toHaveBeenCalled();
    expect(screen.getByRole('alert')).toBeDefined();
  });

  it('requires inline confirmation before restoring default rules', () => {
    const onRestoreDefaultRules = vi.fn();
    render(
      <RulesConfig
        rules={sampleRules}
        onUpdateRule={vi.fn()}
        onCreateRule={vi.fn()}
        onDeleteRule={vi.fn()}
        onRestoreDefaultRules={onRestoreDefaultRules}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Restaurar regras padrão/i }));
    expect(onRestoreDefaultRules).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: /^Confirmar$/i }));
    expect(onRestoreDefaultRules).toHaveBeenCalledTimes(1);
  });
});
