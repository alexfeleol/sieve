import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.tsx';
import { ErrorBoundary } from './components/ErrorBoundary.tsx';
import './index.css';

// Suppress expected Vite HMR WebSocket errors strictly in DEV mode (never in production builds)
if (import.meta.env.DEV) {
  window.addEventListener('unhandledrejection', (event) => {
    const reason = event.reason as { message?: unknown; stack?: unknown } | null | undefined;
    if (
      reason &&
      ((typeof reason.message === 'string' && reason.message.includes('WebSocket')) ||
        (typeof reason.stack === 'string' && reason.stack.includes('@vite/client')))
    ) {
      event.preventDefault();
    }
  });
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ErrorBoundary fallbackTitle="Erro crítico na interface do Sieve">
      <App />
    </ErrorBoundary>
  </StrictMode>
);
