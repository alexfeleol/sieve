import React, { ReactNode } from 'react';
import { AlertTriangle, RotateCcw } from 'lucide-react';

export interface ErrorBoundaryProps {
  children: ReactNode;
  fallbackTitle?: string;
  onReset?: () => void;
}

export interface ErrorBoundaryState {
  hasError: boolean;
  error: Error | null;
}

export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  override state: ErrorBoundaryState = {
    hasError: false,
    error: null,
  };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, error };
  }

  override componentDidCatch(error: Error, errorInfo: React.ErrorInfo): void {
    console.error('ErrorBoundary caught an unhandled error:', error, errorInfo);
  }

  handleReload = (): void => {
    this.setState({ hasError: false, error: null });
    if (this.props.onReset) {
      this.props.onReset();
    } else {
      window.location.reload();
    }
  };

  override render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          className="p-8 max-w-2xl mx-auto my-8 bg-[#0E0E11] border border-rose-900/60 rounded-xl shadow-2xl text-center space-y-4"
        >
          <div className="w-12 h-12 mx-auto rounded-full bg-rose-950/60 border border-rose-800 flex items-center justify-center text-rose-400">
            <AlertTriangle className="w-6 h-6" />
          </div>
          <h2 className="text-base font-bold font-mono text-white">
            {this.props.fallbackTitle || 'Ocorreu uma falha ao renderizar este componente'}
          </h2>
          <p className="text-xs font-mono text-slate-400 leading-relaxed max-w-lg mx-auto">
            {this.state.error?.message ||
              'Erro inesperado de execução. Seus dados continuam preservados com segurança.'}
          </p>
          <div className="pt-2">
            <button
              type="button"
              onClick={this.handleReload}
              className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-mono font-bold uppercase tracking-wider inline-flex items-center gap-2 transition cursor-pointer shadow-md"
            >
              <RotateCcw className="w-4 h-4" />
              <span>Recarregar Visualização</span>
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
