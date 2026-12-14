import React, { useState, useEffect, useRef, FormEvent } from 'react';
import { Shield, AlertTriangle, Loader2, Eye, EyeOff, Check } from 'lucide-react';
import { motion } from 'motion/react';
import type { User } from '../types';
import { validatePasswordComplexity } from '../lib/passwordValidation';

interface LoginProps {
  onLoginSuccess: (sessionId: string, user: User) => void;
}

export default function Login({ onLoginSuccess }: LoginProps) {
  const [checkingStatus, setCheckingStatus] = useState(true);
  const [needsSetup, setNeedsSetup] = useState(false);

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  const onLoginSuccessRef = useRef(onLoginSuccess);
  onLoginSuccessRef.current = onLoginSuccess;

  useEffect(() => {
    const abortCtrl = new AbortController();

    async function checkAuthStatus() {
      try {
        const res = await fetch('/api/auth/status', { signal: abortCtrl.signal });
        if (res.ok) {
          const data = (await res.json()) as { needsSetup?: boolean };
          setNeedsSetup(Boolean(data.needsSetup));
        }
      } catch {
        // Default to standard local login if status endpoint is unreachable
      } finally {
        if (!abortCtrl.signal.aborted) {
          setCheckingStatus(false);
        }
      }
    }

    void checkAuthStatus();
    return () => abortCtrl.abort();
  }, []);

  const passwordChecks = [
    { label: '8+ chars', ok: password.length >= 8 },
    { label: 'A-Z', ok: /[A-Z]/.test(password) },
    { label: 'a-z', ok: /[a-z]/.test(password) },
    { label: '0-9', ok: /\d/.test(password) },
    { label: '!@#', ok: /[^A-Za-z0-9]/.test(password) },
  ];

  const handleSetupSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const trimmedUser = username.trim().toLowerCase();

    if (!trimmedUser || trimmedUser.length < 3) {
      setErrorMsg('Informe um nome de usuário com pelo menos 3 caracteres.');
      return;
    }

    const complexity = validatePasswordComplexity(password.trim());
    if (!complexity.valid) {
      setErrorMsg(`Senha fraca: ${complexity.errors.join(', ')}.`);
      return;
    }

    if (password !== confirmPassword) {
      setErrorMsg('As senhas informadas não conferem.');
      return;
    }

    setLoading(true);
    setErrorMsg('');

    try {
      const res = await fetch('/api/auth/setup', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: trimmedUser,
          password: password.trim(),
        }),
      });

      const data = (await res.json().catch(() => null)) as {
        sessionId?: string;
        user?: User;
        error?: string;
      } | null;

      if (res.ok && data?.user) {
        onLoginSuccessRef.current(data.sessionId || '', data.user);
      } else {
        if (res.status === 403) {
          setNeedsSetup(false);
        }
        setErrorMsg(data?.error || 'Não foi possível criar a conta inicial.');
      }
    } catch {
      setErrorMsg('Incapaz de conectar ao servidor local.');
    } finally {
      setLoading(false);
    }
  };

  const handleLoginSubmit = async (e: FormEvent) => {
    e.preventDefault();

    if (!username.trim() || !password.trim()) {
      setErrorMsg('Informe o usuário e a senha de acesso.');
      return;
    }

    setLoading(true);
    setErrorMsg('');

    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: username.trim(),
          password: password.trim(),
        }),
      });

      const data = (await res.json().catch(() => null)) as {
        sessionId?: string;
        user?: User;
        error?: string;
        needsSetup?: boolean;
      } | null;

      if (res.ok && data?.user) {
        onLoginSuccessRef.current(data.sessionId || '', data.user);
      } else {
        if (res.status === 409 && data?.needsSetup) {
          setNeedsSetup(true);
          setConfirmPassword('');
          setErrorMsg('');
          return;
        }
        setErrorMsg(data?.error || 'Usuário ou senha inválidos.');
      }
    } catch {
      setErrorMsg('Incapaz de conectar ao servidor local.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      id="login-container"
      className="min-h-screen bg-[#0A0A0B] text-zinc-300 flex flex-col items-center justify-center p-6 relative overflow-hidden font-sans"
    >
      <div className="absolute inset-0 bg-[linear-gradient(to_right,#18181b_1px,transparent_1px),linear-gradient(to_bottom,#18181b_1px,transparent_1px)] bg-[size:4rem_4rem] [mask-image:radial-gradient(ellipse_60%_50%_at_50%_40%,#000_70%,transparent_100%)] opacity-20 pointer-events-none" />
      <div className="absolute top-1/3 left-1/2 -translate-x-1/2 -translate-y-1/2 w-96 h-96 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />

      <motion.div
        initial={{ opacity: 0, scale: 0.98, y: 12 }}
        animate={{ opacity: 1, scale: 1, y: 0 }}
        transition={{ duration: 0.3 }}
        className="w-full max-w-sm bg-[#0E0E11]/95 border border-zinc-800/80 rounded-2xl shadow-2xl p-7 relative z-10 backdrop-blur-sm"
      >
        <div className="text-center mb-6">
          <div className="inline-flex items-center justify-center p-3 bg-zinc-900 border border-zinc-800 rounded-xl mb-3 shadow-[0_0_20px_rgba(6,182,212,0.12)]">
            <Shield className="w-7 h-7 text-cyan-400" />
          </div>
          <h1 className="text-2xl font-black tracking-[0.2em] text-white font-mono">Sieve</h1>
          {!checkingStatus && needsSetup && (
            <p className="mt-2 text-xs font-mono text-zinc-400">
              Primeiro acesso — crie seu usuário e senha
            </p>
          )}
        </div>

        {errorMsg && (
          <div
            role="alert"
            className="p-3 bg-rose-950/30 border border-rose-900/60 text-rose-200 rounded-xl text-xs mb-4 flex items-center gap-2.5 animate-fade-in font-mono"
          >
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}

        {checkingStatus ? (
          <div className="py-8 flex items-center justify-center gap-2 text-xs font-mono text-zinc-400">
            <Loader2 className="w-4 h-4 animate-spin text-cyan-400" />
            <span>Carregando...</span>
          </div>
        ) : (
          <form
            onSubmit={needsSetup ? handleSetupSubmit : handleLoginSubmit}
            className="space-y-4"
          >
            <div className="space-y-1.5">
              <label
                htmlFor={needsSetup ? 'setup-username' : 'login-username'}
                className="block text-xs font-mono text-zinc-400 font-medium"
              >
                Usuário
              </label>
              <input
                id={needsSetup ? 'setup-username' : 'login-username'}
                type="text"
                autoComplete="username"
                placeholder={needsSetup ? 'ex: admin' : undefined}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full bg-[#141418] border border-zinc-800 focus:border-cyan-500/80 rounded-xl px-3.5 py-2.5 text-xs font-mono text-white placeholder:text-zinc-600 focus:outline-none focus:ring-1 focus:ring-cyan-500 transition duration-150"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor={needsSetup ? 'setup-password' : 'login-password'}
                className="block text-xs font-mono text-zinc-400 font-medium"
              >
                Senha
              </label>
              <div className="relative">
                <input
                  id={needsSetup ? 'setup-password' : 'login-password'}
                  type={showPassword ? 'text' : 'password'}
                  autoComplete={needsSetup ? 'new-password' : 'current-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full bg-[#141418] border border-zinc-800 focus:border-cyan-500/80 rounded-xl px-3.5 pr-10 py-2.5 text-xs font-mono text-white focus:outline-none focus:ring-1 focus:ring-cyan-500 transition duration-150"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  aria-label={showPassword ? 'Ocultar senha' : 'Exibir senha'}
                  className="absolute inset-y-0 right-0 pr-3 flex items-center text-zinc-400 hover:text-zinc-200 cursor-pointer focus-visible:outline-none focus-visible:text-cyan-400"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>

              {needsSetup && password.length > 0 && (
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-1">
                  {passwordChecks.map((check) => (
                    <span
                      key={check.label}
                      className={`inline-flex items-center gap-1 text-[10px] font-mono ${
                        check.ok ? 'text-emerald-400' : 'text-zinc-500'
                      }`}
                    >
                      <Check className="w-3 h-3" />
                      {check.label}
                    </span>
                  ))}
                </div>
              )}
            </div>

            {needsSetup && (
              <div className="space-y-1.5">
                <label
                  htmlFor="setup-confirm-password"
                  className="block text-xs font-mono text-zinc-400 font-medium"
                >
                  Confirmar Senha
                </label>
                <input
                  id="setup-confirm-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className="w-full bg-[#141418] border border-zinc-800 focus:border-cyan-500/80 rounded-xl px-3.5 py-2.5 text-xs font-mono text-white focus:outline-none focus:ring-1 focus:ring-cyan-500 transition duration-150"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              aria-label={needsSetup ? 'Criar Conta e Entrar' : 'Entrar'}
              aria-busy={loading}
              className="w-full flex items-center justify-center bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold py-2.5 px-4 rounded-xl transition duration-150 text-xs font-mono uppercase tracking-wider cursor-pointer shadow-[0_0_15px_rgba(6,182,212,0.2)] disabled:opacity-50 focus-visible:ring-2 focus-visible:ring-cyan-400 focus-visible:outline-none mt-2"
            >
              {loading ? (
                <span className="flex items-center gap-2">
                  <Loader2 className="w-4 h-4 animate-spin text-slate-950" />
                  <span>{needsSetup ? 'Criando...' : 'Entrando...'}</span>
                </span>
              ) : (
                <span>{needsSetup ? 'Criar Conta e Entrar' : 'Entrar'}</span>
              )}
            </button>
          </form>
        )}

        <div className="mt-6 pt-4 border-t border-zinc-800/40 text-center space-y-1">
          <div className="text-xs font-mono text-zinc-400 tracking-wider">
            Tratamento de Credenciais
          </div>
          <div className="text-[10px] font-mono text-zinc-600">v1.0.56</div>
        </div>
      </motion.div>
    </div>
  );
}
