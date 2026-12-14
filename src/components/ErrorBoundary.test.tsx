// @vitest-environment jsdom
import React from 'react';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';
import { ErrorBoundary } from './ErrorBoundary';

function Boom({ shouldThrow }: { shouldThrow: boolean }) {
  if (shouldThrow) {
    throw new Error('Render exploded');
  }
  return <div>Conteúdo Saudável</div>;
}

describe('ErrorBoundary component', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('renders children normally when no error occurs', () => {
    render(
      <ErrorBoundary>
        <Boom shouldThrow={false} />
      </ErrorBoundary>
    );
    expect(screen.getByText('Conteúdo Saudável')).toBeDefined();
  });

  it('catches render errors, displays fallback alert, and recovers via reset button', () => {
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReset = vi.fn();

    const { rerender } = render(
      <ErrorBoundary fallbackTitle="Erro no Módulo" onReset={onReset}>
        <Boom shouldThrow={true} />
      </ErrorBoundary>
    );

    expect(screen.getByRole('alert')).toBeDefined();
    expect(screen.getByText('Erro no Módulo')).toBeDefined();
    expect(screen.getByText('Render exploded')).toBeDefined();

    rerender(
      <ErrorBoundary fallbackTitle="Erro no Módulo" onReset={onReset}>
        <Boom shouldThrow={false} />
      </ErrorBoundary>
    );

    fireEvent.click(screen.getByRole('button', { name: /Recarregar Visualização/i }));
    expect(onReset).toHaveBeenCalledTimes(1);
    expect(screen.getByText('Conteúdo Saudável')).toBeDefined();
    consoleSpy.mockRestore();
  });
});
