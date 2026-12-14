import React, { useState, useEffect, FormEvent } from 'react';
import {
  User as UserIcon,
  AtSign,
  Lock,
  Unlock,
  KeyRound,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  Loader2,
  Eye,
  EyeOff,
  Calendar,
  X,
  Check,
  Info,
} from 'lucide-react';
import { User } from '../types';
import { saveOfflineUser } from '../lib/offlineStorage';
import { validatePasswordComplexity, getPasswordStrengthLabel } from '../lib/passwordValidation';

interface UserProfileProps {
  sessionId: string;
  currentUser: User | null;
  onUpdateCurrentUser: (updatedUser: User) => void;
  theme?: 'dark' | 'light';
}

export default function UserProfile({
  sessionId,
  currentUser,
  onUpdateCurrentUser,
}: UserProfileProps) {
  const derivedUsername =
    currentUser?.username ||
    (currentUser?.email ? currentUser.email.split('@')[0] : 'admin');

  // Form state: Basic info
  const [name, setName] = useState<string>(currentUser?.name || '');
  const [username, setUsername] = useState<string>(derivedUsername);
  const [savingInfo, setSavingInfo] = useState<boolean>(false);
  const [infoSuccess, setInfoSuccess] = useState<string>('');
  const [infoError, setInfoError] = useState<string>('');

  // Form state: Password update with verification step & complexity
  const [currentPassword, setCurrentPassword] = useState<string>('');
  const [isCurrentPasswordVerified, setIsCurrentPasswordVerified] = useState<boolean>(false);
  const [verifyingCurrentPassword, setVerifyingCurrentPassword] = useState<boolean>(false);
  const [currentPasswordError, setCurrentPasswordError] = useState<string>('');
  const [currentPasswordSuccess, setCurrentPasswordSuccess] = useState<string>('');
  const [showCurrentPass, setShowCurrentPass] = useState<boolean>(false);

  const [newPassword, setNewPassword] = useState<string>('');
  const [showNewPass, setShowNewPass] = useState<boolean>(false);
  const [confirmPassword, setConfirmPassword] = useState<string>('');
  const [showConfirmPass, setShowConfirmPass] = useState<boolean>(false);

  const [hasPassword, setHasPassword] = useState<boolean>(true);
  const [savingPassword, setSavingPassword] = useState<boolean>(false);
  const [passwordSuccess, setPasswordSuccess] = useState<string>('');
  const [passwordError, setPasswordError] = useState<string>('');

  // Sync inputs with currentUser changes
  useEffect(() => {
    if (currentUser) {
      setName(currentUser.name || '');
      setUsername(
        currentUser.username ||
          (currentUser.email ? currentUser.email.split('@')[0] : 'admin')
      );
    }
  }, [currentUser]);

  // Load detailed profile status from backend
  useEffect(() => {
    if (!currentUser) return;
    let isCancelled = false;

    fetch('/api/user/profile', {
      credentials: 'include',
      headers: sessionId ? { Authorization: `Bearer ${sessionId}` } : undefined,
    })
      .then(async (res) => {
        if (!res.ok) return null;
        return res.json();
      })
      .then((data) => {
        if (!isCancelled && data && data.user) {
          setHasPassword(Boolean(data.user.hasPassword));
          if (data.user.name) setName((prev) => prev || data.user.name);
          if (data.user.username) setUsername(data.user.username);
        }
      })
      .catch(() => {
        // Offline mode or fetch failed, fallback gracefully
      });

    return () => {
      isCancelled = true;
    };
  }, [sessionId, currentUser]);

  // Clear feedback messages after 5 seconds
  useEffect(() => {
    if (infoSuccess) {
      const t = setTimeout(() => setInfoSuccess(''), 5000);
      return () => clearTimeout(t);
    }
  }, [infoSuccess]);

  useEffect(() => {
    if (passwordSuccess) {
      const t = setTimeout(() => setPasswordSuccess(''), 5000);
      return () => clearTimeout(t);
    }
  }, [passwordSuccess]);

  // 1. Submit basic profile info (display name)
  const handleSaveBasicInfo = async (e: FormEvent) => {
    e.preventDefault();
    setInfoError('');
    setInfoSuccess('');

    const trimmedName = name.trim();
    if (trimmedName.length < 2) {
      setInfoError('O nome de exibição deve conter no mínimo 2 caracteres.');
      return;
    }

    setSavingInfo(true);
    try {
      const res = await fetch('/api/user/profile', {
        method: 'PUT',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          ...(sessionId ? { Authorization: `Bearer ${sessionId}` } : {}),
        },
        body: JSON.stringify({
          name: trimmedName,
        }),
      });

      const data = await res.json().catch(() => null);

      if (!res.ok) {
        throw new Error(data?.error || 'Falha ao atualizar dados de perfil.');
      }

      if (data && data.user) {
        const updatedUser: User = {
          ...currentUser,
          ...data.user,
          role: 'admin',
          isMaster: true,
        };
        onUpdateCurrentUser(updatedUser);
        saveOfflineUser(updatedUser);
      } else {
        const localUpdated: User = {
          id: currentUser?.id || 'usr_local',
          username,
          name: trimmedName,
          role: 'admin',
          isMaster: true,
          createdAt: currentUser?.createdAt,
        };
        onUpdateCurrentUser(localUpdated);
        saveOfflineUser(localUpdated);
      }

      setInfoSuccess('Informações de perfil atualizadas com sucesso!');
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Erro ao comunicar com o servidor.';
      setInfoError(msg);
    } finally {
      setSavingInfo(false);
    }
  };

  // Handler for typing current password (resets verification if modified)
  const handleCurrentPasswordChange = (val: string) => {
    setCurrentPassword(val);
    if (isCurrentPasswordVerified) {
      setIsCurrentPasswordVerified(false);
      setCurrentPasswordSuccess('');
    }
    if (currentPasswordError) {
      setCurrentPasswordError('');
    }
  };

  // Handler for verifying current password
  const handleVerifyCurrentPassword = async (e?: FormEvent) => {
    if (e) e.preventDefault();
    setCurrentPasswordError('');
    setCurrentPasswordSuccess('');

    const trimmed = currentPassword.trim();
    if (!trimmed) {
      setCurrentPasswordError('Informe a sua senha atual para validação.');
      return;
    }

    setVerifyingCurrentPassword(true);
    try {
      const res = await fetch('/api/user/verify-password', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          ...(sessionId ? { Authorization: `Bearer ${sessionId}` } : {}),
        },
        body: JSON.stringify({ currentPassword: trimmed }),
      });

      const data = await res.json().catch(() => null);

      if (!res.ok || !data?.valid) {
        setIsCurrentPasswordVerified(false);
        setCurrentPasswordError(data?.error || 'A senha atual informada está incorreta.');
        return;
      }

      setIsCurrentPasswordVerified(true);
      setCurrentPasswordSuccess('Senha atual verificada com sucesso! Defina sua nova senha abaixo.');
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Erro ao validar senha atual com o servidor.';
      setIsCurrentPasswordVerified(false);
      setCurrentPasswordError(msg);
    } finally {
      setVerifyingCurrentPassword(false);
    }
  };

  // 2. Submit password change
  const handleUpdatePassword = async (e: FormEvent) => {
    e.preventDefault();
    setPasswordError('');
    setPasswordSuccess('');

    if (!isCurrentPasswordVerified) {
      setPasswordError('Você precisa validar sua senha atual antes de definir uma nova senha.');
      return;
    }

    const complexity = validatePasswordComplexity(newPassword);
    if (!complexity.valid) {
      setPasswordError(
        `A nova senha não atende aos requisitos de complexidade: ${complexity.errors.join(', ')}.`
      );
      return;
    }

    if (newPassword !== confirmPassword) {
      setPasswordError('A confirmação da senha não confere com a nova senha digitada.');
      return;
    }

    if (newPassword.trim() === currentPassword.trim()) {
      setPasswordError('A nova senha deve ser diferente da senha atual.');
      return;
    }

    setSavingPassword(true);
    try {
      const res = await fetch('/api/user/profile', {
        method: 'PUT',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          ...(sessionId ? { Authorization: `Bearer ${sessionId}` } : {}),
        },
        body: JSON.stringify({
          name: name.trim(),
          currentPassword: currentPassword.trim(),
          newPassword: newPassword.trim(),
        }),
      });

      const data = await res.json().catch(() => null);

      if (!res.ok) {
        throw new Error(data?.error || 'Falha ao atualizar a senha.');
      }

      setHasPassword(true);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setIsCurrentPasswordVerified(false);
      setCurrentPasswordSuccess('');
      setPasswordSuccess('Senha de acesso alterada com sucesso!');
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Erro ao comunicar com o servidor.';
      setPasswordError(msg);
    } finally {
      setSavingPassword(false);
    }
  };

  const complexity = validatePasswordComplexity(newPassword);
  const strengthInfo = getPasswordStrengthLabel(complexity.score);
  const passwordsMatch =
    newPassword.length > 0 && confirmPassword.length > 0 && newPassword === confirmPassword;
  const isSameAsCurrent =
    isCurrentPasswordVerified &&
    newPassword.length > 0 &&
    currentPassword.length > 0 &&
    newPassword.trim() === currentPassword.trim();
  const canSubmitPassword =
    isCurrentPasswordVerified &&
    complexity.valid &&
    passwordsMatch &&
    !isSameAsCurrent &&
    !savingPassword;

  return (
    <div className="space-y-8 max-w-5xl mx-auto pb-12">
      {/* Page Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800/60 pb-6">
        <div>
          <div className="flex items-center gap-3 mb-1">
            <div className="p-2 bg-cyan-950/40 border border-cyan-800/50 rounded-lg text-cyan-400">
              <UserIcon className="w-5 h-5" />
            </div>
            <h1 className="text-xl font-bold font-mono tracking-tight text-white flex items-center gap-2">
              Perfil do Usuário
            </h1>
          </div>
          <p className="text-xs font-mono text-slate-400">
            Gerencie sua identificação e senha de acesso local
          </p>
        </div>

        <div className="flex items-center gap-2">
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md text-xs font-mono border bg-cyan-950/40 text-cyan-300 border-cyan-800/60">
            <ShieldCheck className="w-3.5 h-3.5" />
            Administrador
          </span>
        </div>
      </div>

      {/* Identity Summary Card */}
      <div className="bg-[#0E0E11] border border-slate-800/60 rounded-xl p-6 shadow-lg">
        <div className="flex flex-col sm:flex-row sm:items-center gap-5">
          <div className="w-16 h-16 rounded-2xl bg-gradient-to-br from-cyan-900/60 via-slate-900 to-slate-950 border border-cyan-700/40 flex items-center justify-center text-xl font-bold font-mono text-cyan-300 shadow-inner shrink-0">
            {currentUser?.name ? currentUser.name.substring(0, 2).toUpperCase() : 'AD'}
          </div>

          <div className="flex-1 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-bold text-white font-mono">
                {currentUser?.name || 'Administrador'}
              </h2>
              <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-cyan-950/60 text-cyan-300 border border-cyan-800/60 font-semibold">
                Uso Único Local
              </span>
            </div>
            <p className="text-xs font-mono text-slate-400 flex items-center gap-2">
              <AtSign className="w-3.5 h-3.5 text-slate-500" />
              <span>{username}</span>
            </p>
            {currentUser?.createdAt && (
              <p className="text-[11px] font-mono text-slate-500 flex items-center gap-2">
                <Calendar className="w-3 h-3 text-slate-600" />
                <span>
                  Criado em: {new Date(currentUser.createdAt).toLocaleDateString('pt-BR')}
                </span>
              </p>
            )}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
        {/* 1. Basic Information Form */}
        <div className="bg-[#0E0E11] border border-slate-800/60 rounded-xl p-6 shadow-lg flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2.5 pb-4 mb-5 border-b border-slate-800/50">
              <UserIcon className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-bold font-mono uppercase tracking-wider text-slate-200">
                Dados da Conta
              </h3>
            </div>

            {infoSuccess && (
              <div className="mb-4 p-3 rounded-lg bg-emerald-950/30 border border-emerald-800/60 text-emerald-300 text-xs font-mono flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
                <span>{infoSuccess}</span>
              </div>
            )}

            {infoError && (
              <div className="mb-4 p-3 rounded-lg bg-rose-950/30 border border-rose-800/60 text-rose-300 text-xs font-mono flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
                <span>{infoError}</span>
              </div>
            )}

            <form id="profile-info-form" onSubmit={handleSaveBasicInfo} className="space-y-4">
              <div>
                <label
                  htmlFor="profile-display-name"
                  className="block text-xs font-mono uppercase text-slate-400 mb-1.5 font-bold"
                >
                  Nome de Exibição
                </label>
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-500">
                    <UserIcon className="w-4 h-4" />
                  </div>
                  <input
                    id="profile-display-name"
                    type="text"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    required
                    placeholder="Seu nome de exibição"
                    className="w-full bg-[#141418] border border-slate-800 rounded-lg pl-9 pr-3 py-2 text-xs font-mono text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500 transition"
                  />
                </div>
              </div>

              <div>
                <label
                  htmlFor="profile-username"
                  className="block text-xs font-mono uppercase text-slate-400 mb-1.5 font-bold"
                >
                  Usuário de Acesso
                </label>
                <div className="relative">
                  <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-500">
                    <AtSign className="w-4 h-4" />
                  </div>
                  <input
                    id="profile-username"
                    type="text"
                    value={username}
                    disabled
                    className="w-full bg-[#121216] border border-slate-800 rounded-lg pl-9 pr-3 py-2 text-xs font-mono text-slate-400 cursor-not-allowed select-none"
                  />
                </div>
                <p className="text-[10px] font-mono text-slate-500 mt-1">
                  Identificador único utilizado no login local desta instância.
                </p>
              </div>
            </form>
          </div>

          <div className="pt-6 border-t border-slate-800/40 mt-6">
            <button
              type="submit"
              form="profile-info-form"
              disabled={savingInfo}
              className="w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-mono text-xs font-bold uppercase tracking-wider transition shadow-md disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none"
            >
              {savingInfo ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Salvando Dados...</span>
                </>
              ) : (
                <>
                  <CheckCircle2 className="w-4 h-4" />
                  <span>Salvar Alterações de Perfil</span>
                </>
              )}
            </button>
          </div>
        </div>

        {/* 2. Password Modification Form */}
        <div className="bg-[#0E0E11] border border-slate-800/60 rounded-xl p-6 shadow-lg flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between gap-2.5 pb-4 mb-5 border-b border-slate-800/50">
              <div className="flex items-center gap-2.5">
                <KeyRound className="w-4 h-4 text-cyan-400" />
                <h3 className="text-sm font-bold font-mono uppercase tracking-wider text-slate-200">
                  Segurança & Senha
                </h3>
              </div>
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded text-[11px] font-mono border ${
                  isCurrentPasswordVerified
                    ? 'bg-emerald-950/40 text-emerald-300 border-emerald-800/60'
                    : 'bg-slate-800/60 text-slate-400 border-slate-700/60'
                }`}
              >
                {isCurrentPasswordVerified ? (
                  <>
                    <Unlock className="w-3 h-3 text-emerald-400" />
                    <span>Liberado para Edição</span>
                  </>
                ) : (
                  <>
                    <Lock className="w-3 h-3 text-slate-500" />
                    <span>Bloqueado (Autentique-se)</span>
                  </>
                )}
              </span>
            </div>

            {passwordSuccess && (
              <div className="mb-4 p-3 rounded-lg bg-emerald-950/30 border border-emerald-800/60 text-emerald-300 text-xs font-mono flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
                <span>{passwordSuccess}</span>
              </div>
            )}

            {passwordError && (
              <div className="mb-4 p-3 rounded-lg bg-rose-950/30 border border-rose-800/60 text-rose-300 text-xs font-mono flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
                <span>{passwordError}</span>
              </div>
            )}

            <form id="password-form" onSubmit={handleUpdatePassword} className="space-y-5">
              {/* Step 1: Senha Atual */}
              <div className="p-3.5 bg-[#141418] border border-slate-800/80 rounded-lg space-y-2.5">
                <div className="flex items-center justify-between">
                  <label
                    htmlFor="profile-current-password"
                    className="block text-xs font-mono uppercase text-slate-300 font-bold flex items-center gap-1.5"
                  >
                    <span className="w-4 h-4 rounded-full bg-cyan-950 text-cyan-400 border border-cyan-800 flex items-center justify-center text-[10px]">
                      1
                    </span>
                    <span>Senha Atual</span>
                  </label>
                  {isCurrentPasswordVerified && (
                    <span className="text-[11px] font-mono text-emerald-400 flex items-center gap-1 font-bold">
                      <Check className="w-3.5 h-3.5" />
                      Senha Confirmada
                    </span>
                  )}
                </div>

                <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
                  <div className="relative flex-1">
                    <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-500">
                      <Lock className="w-4 h-4" />
                    </div>
                    <input
                      id="profile-current-password"
                      type={showCurrentPass ? 'text' : 'password'}
                      aria-label="Senha Atual"
                      value={currentPassword}
                      onChange={(e) => handleCurrentPasswordChange(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' && !isCurrentPasswordVerified) {
                          e.preventDefault();
                          void handleVerifyCurrentPassword();
                        }
                      }}
                      placeholder="Digite sua senha atual"
                      className="w-full bg-[#0E0E11] border border-slate-800 rounded-lg pl-9 pr-10 py-2 text-xs font-mono text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500 transition"
                    />
                    <button
                      type="button"
                      aria-label={showCurrentPass ? 'Ocultar senha atual' : 'Exibir senha atual'}
                      onClick={() => setShowCurrentPass(!showCurrentPass)}
                      className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-400 hover:text-slate-200 transition cursor-pointer"
                    >
                      {showCurrentPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>

                  <button
                    type="button"
                    aria-label="Validar Senha"
                    onClick={() => void handleVerifyCurrentPassword()}
                    disabled={verifyingCurrentPassword || !currentPassword.trim()}
                    className={`px-3.5 py-2 rounded-lg font-mono text-xs font-bold uppercase tracking-wider transition flex items-center justify-center gap-1.5 shrink-0 shadow-sm cursor-pointer disabled:cursor-not-allowed ${
                      isCurrentPasswordVerified
                        ? 'bg-emerald-950/40 text-emerald-300 border border-emerald-800/60 hover:bg-emerald-900/40'
                        : 'bg-cyan-600 hover:bg-cyan-500 text-white disabled:opacity-50'
                    }`}
                  >
                    {verifyingCurrentPassword ? (
                      <>
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        <span>Validando...</span>
                      </>
                    ) : isCurrentPasswordVerified ? (
                      <>
                        <Check className="w-3.5 h-3.5" />
                        <span>Revalidar</span>
                      </>
                    ) : (
                      <>
                        <KeyRound className="w-3.5 h-3.5" />
                        <span>Validar Senha</span>
                      </>
                    )}
                  </button>
                </div>

                {currentPasswordError && (
                  <div
                    role="alert"
                    className="p-2 rounded bg-rose-950/40 border border-rose-800/60 text-rose-300 text-[11px] font-mono flex items-center gap-1.5"
                  >
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-rose-400" />
                    <span>{currentPasswordError}</span>
                  </div>
                )}

                {currentPasswordSuccess && (
                  <div
                    role="status"
                    className="p-2 rounded bg-emerald-950/40 border border-emerald-800/60 text-emerald-300 text-[11px] font-mono flex items-center gap-1.5"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0 text-emerald-400" />
                    <span>{currentPasswordSuccess}</span>
                  </div>
                )}

                {!isCurrentPasswordVerified && !currentPasswordError && (
                  <p className="text-[11px] font-mono text-slate-500 flex items-center gap-1.5">
                    <Info className="w-3.5 h-3.5 shrink-0 text-slate-600" />
                    <span>
                      {hasPassword
                        ? 'Insira sua senha atual e clique no botão de validação para autorizar a definição de uma nova senha.'
                        : 'Cadastre uma senha local forte na Etapa 2 para proteger o acesso à sua conta.'}
                    </span>
                  </p>
                )}
              </div>

              {/* Step 2 Banner when locked vs unlocked */}
              {!isCurrentPasswordVerified ? (
                <div className="p-4 rounded-lg bg-slate-900/60 border border-slate-800/80 text-center space-y-2">
                  <div className="w-8 h-8 rounded-full bg-slate-800/80 border border-slate-700/60 mx-auto flex items-center justify-center text-slate-400">
                    <Lock className="w-4 h-4" />
                  </div>
                  <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-300">
                    Campos de Nova Senha Bloqueados
                  </h4>
                  <p className="text-[11px] font-mono text-slate-500 max-w-sm mx-auto">
                    Para garantir a segurança da conta, valide a sua senha atual na Etapa 1 para
                    desbloquear a definição e confirmação da nova senha.
                  </p>
                </div>
              ) : null}

              {/* Step 2: Nova Senha & Confirmação */}
              <div
                className={`space-y-4 transition-opacity duration-200 ${
                  !isCurrentPasswordVerified ? 'opacity-40 pointer-events-none select-none' : 'opacity-100'
                }`}
              >
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label
                      htmlFor="profile-new-password"
                      className="block text-xs font-mono uppercase text-slate-300 font-bold flex items-center gap-1.5"
                    >
                      <span className="w-4 h-4 rounded-full bg-cyan-950 text-cyan-400 border border-cyan-800 flex items-center justify-center text-[10px]">
                        2
                      </span>
                      <span>Nova Senha</span>
                    </label>
                    {isCurrentPasswordVerified && newPassword.length > 0 && (
                      <span className={`text-[11px] font-mono font-bold ${strengthInfo.color.split(' ')[0]}`}>
                        {strengthInfo.label}
                      </span>
                    )}
                  </div>
                  <div className="relative">
                    <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-500">
                      <KeyRound className="w-4 h-4" />
                    </div>
                    <input
                      id="profile-new-password"
                      type={showNewPass ? 'text' : 'password'}
                      aria-label="Nova Senha"
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      disabled={!isCurrentPasswordVerified}
                      placeholder={
                        isCurrentPasswordVerified
                          ? 'Ex: SenhaForte@2026#'
                          : 'Bloqueado — valide a senha atual primeiro'
                      }
                      className="w-full bg-[#141418] border border-slate-800 rounded-lg pl-9 pr-10 py-2 text-xs font-mono text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500 transition disabled:cursor-not-allowed"
                    />
                    <button
                      type="button"
                      aria-label={showNewPass ? 'Ocultar nova senha' : 'Exibir nova senha'}
                      disabled={!isCurrentPasswordVerified}
                      onClick={() => setShowNewPass(!showNewPass)}
                      className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-400 hover:text-slate-200 transition disabled:opacity-50 cursor-pointer"
                    >
                      {showNewPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>

                  {/* Password Strength Meter */}
                  {isCurrentPasswordVerified && newPassword.length > 0 && (
                    <div className="mt-2 space-y-1.5">
                      <div className="w-full bg-slate-800/80 rounded-full h-1.5 overflow-hidden flex">
                        <div
                          className={`h-full transition-all duration-300 ${strengthInfo.color.split(' ')[1]}`}
                          style={{ width: `${(complexity.score / 5) * 100}%` }}
                        />
                      </div>
                    </div>
                  )}

                  {/* Password Complexity Checklist */}
                  {isCurrentPasswordVerified && (
                    <div className="mt-3 p-3 bg-[#101014] border border-slate-800/60 rounded-lg space-y-1.5">
                      <span className="block text-[10px] font-mono uppercase tracking-wider text-slate-400 font-bold mb-1">
                        Critérios Obrigatórios de Complexidade:
                      </span>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-2 gap-y-1 text-[11px] font-mono">
                        <div
                          className={`flex items-center gap-1.5 ${
                            complexity.checks.minLength ? 'text-emerald-400 font-bold' : 'text-slate-500'
                          }`}
                        >
                          {complexity.checks.minLength ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                          ) : (
                            <span className="w-3.5 text-center text-slate-600 font-bold">○</span>
                          )}
                          <span>Mínimo de 8 caracteres</span>
                        </div>
                        <div
                          className={`flex items-center gap-1.5 ${
                            complexity.checks.hasUppercase ? 'text-emerald-400 font-bold' : 'text-slate-500'
                          }`}
                        >
                          {complexity.checks.hasUppercase ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                          ) : (
                            <span className="w-3.5 text-center text-slate-600 font-bold">○</span>
                          )}
                          <span>1 letra maiúscula (A-Z)</span>
                        </div>
                        <div
                          className={`flex items-center gap-1.5 ${
                            complexity.checks.hasLowercase ? 'text-emerald-400 font-bold' : 'text-slate-500'
                          }`}
                        >
                          {complexity.checks.hasLowercase ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                          ) : (
                            <span className="w-3.5 text-center text-slate-600 font-bold">○</span>
                          )}
                          <span>1 letra minúscula (a-z)</span>
                        </div>
                        <div
                          className={`flex items-center gap-1.5 ${
                            complexity.checks.hasNumber ? 'text-emerald-400 font-bold' : 'text-slate-500'
                          }`}
                        >
                          {complexity.checks.hasNumber ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                          ) : (
                            <span className="w-3.5 text-center text-slate-600 font-bold">○</span>
                          )}
                          <span>1 número (0-9)</span>
                        </div>
                        <div
                          className={`flex items-center gap-1.5 sm:col-span-2 ${
                            complexity.checks.hasSpecial ? 'text-emerald-400 font-bold' : 'text-slate-500'
                          }`}
                        >
                          {complexity.checks.hasSpecial ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                          ) : (
                            <span className="w-3.5 text-center text-slate-600 font-bold">○</span>
                          )}
                          <span>1 caractere especial (!@#$%^&*...)</span>
                        </div>
                      </div>

                      {isSameAsCurrent && (
                        <div className="pt-1 text-[11px] font-mono text-rose-400 font-bold flex items-center gap-1.5">
                          <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                          <span>A nova senha não pode ser idêntica à senha atual.</span>
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {/* Step 3: Confirmar Nova Senha */}
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label
                      htmlFor="profile-confirm-password"
                      className="block text-xs font-mono uppercase text-slate-300 font-bold flex items-center gap-1.5"
                    >
                      <span className="w-4 h-4 rounded-full bg-cyan-950 text-cyan-400 border border-cyan-800 flex items-center justify-center text-[10px]">
                        3
                      </span>
                      <span>Confirmar Nova Senha</span>
                    </label>
                    {isCurrentPasswordVerified && confirmPassword.length > 0 && (
                      <span
                        className={`text-[11px] font-mono font-bold flex items-center gap-1 ${
                          passwordsMatch ? 'text-emerald-400' : 'text-rose-400'
                        }`}
                      >
                        {passwordsMatch ? (
                          <>
                            <Check className="w-3.5 h-3.5" />
                            <span>Senhas Conferem</span>
                          </>
                        ) : (
                          <>
                            <X className="w-3.5 h-3.5" />
                            <span>Não Conferem</span>
                          </>
                        )}
                      </span>
                    )}
                  </div>
                  <div className="relative">
                    <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-500">
                      <KeyRound className="w-4 h-4" />
                    </div>
                    <input
                      id="profile-confirm-password"
                      type={showConfirmPass ? 'text' : 'password'}
                      aria-label="Confirmar Nova Senha"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      disabled={!isCurrentPasswordVerified}
                      placeholder={
                        isCurrentPasswordVerified
                          ? 'Repita exatamente a nova senha'
                          : 'Bloqueado — confirme após validação'
                      }
                      className="w-full bg-[#141418] border border-slate-800 rounded-lg pl-9 pr-10 py-2 text-xs font-mono text-slate-200 placeholder-slate-600 focus:outline-none focus:border-cyan-500 transition disabled:cursor-not-allowed"
                    />
                    <button
                      type="button"
                      aria-label={
                        showConfirmPass ? 'Ocultar confirmação de senha' : 'Exibir confirmação de senha'
                      }
                      disabled={!isCurrentPasswordVerified}
                      onClick={() => setShowConfirmPass(!showConfirmPass)}
                      className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-400 hover:text-slate-200 transition disabled:opacity-50 cursor-pointer"
                    >
                      {showConfirmPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>
              </div>
            </form>
          </div>

          <div className="pt-6 border-t border-slate-800/40 mt-6">
            <button
              type="submit"
              form="password-form"
              disabled={!canSubmitPassword}
              className={`w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg font-mono text-xs font-bold uppercase tracking-wider transition border shadow-md focus-visible:ring-2 focus-visible:ring-cyan-500 focus-visible:outline-none ${
                canSubmitPassword
                  ? 'bg-cyan-600 hover:bg-cyan-500 border-cyan-500 text-white cursor-pointer'
                  : 'bg-slate-800/80 border-slate-700/60 text-slate-400 cursor-not-allowed opacity-60'
              }`}
            >
              {savingPassword ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin text-cyan-400" />
                  <span>Atualizando Senha...</span>
                </>
              ) : (
                <>
                  <Lock className="w-4 h-4 text-cyan-400" />
                  <span>Atualizar Senha de Acesso</span>
                </>
              )}
            </button>
            {!isCurrentPasswordVerified && (
              <p className="text-[10px] font-mono text-slate-500 text-center mt-2">
                * Valide a sua senha atual na Etapa 1 para desbloquear o salvamento
              </p>
            )}
            {isCurrentPasswordVerified && !canSubmitPassword && !savingPassword && (
              <p className="text-[10px] font-mono text-amber-400/90 text-center mt-2">
                {!complexity.valid
                  ? '* A nova senha precisa atender a todos os 5 critérios de complexidade'
                  : !passwordsMatch
                    ? '* Confirme a nova senha exatamente igual no campo de confirmação'
                    : isSameAsCurrent
                      ? '* A nova senha deve ser diferente da senha atual'
                      : ''}
              </p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
