import React, { useState } from 'react';
import {
  ArrowLeft,
  Clock,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Moon,
  Server,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sun,
  X,
} from 'lucide-react';
import type { TwoFactorLoginChallenge } from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import { isStrongPassword, PasswordStrengthChecklist } from './PasswordStrengthChecklist';

export function LoginView({
  darkMode,
  onToggleTheme,
}: {
  darkMode: boolean;
  onToggleTheme: () => void;
}) {
  const { status, sessionNotice, clearSessionNotice, login, verifyTwoFactorLogin, setupInitialAdmin } =
    useAuth();
  const isSetup = Boolean(status?.requiresInitialSetup);

  const [username, setUsername] = useState(isSetup ? 'admin' : '');
  const [fullName, setFullName] = useState('Administrador Linux');
  const [email, setEmail] = useState('admin@servidor.local');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Two-step 2FA state
  const [twoFactorChallenge, setTwoFactorChallenge] = useState<TwoFactorLoginChallenge | null>(
    null
  );
  const [twoFactorCode, setTwoFactorCode] = useState('');
  const [useRecoveryCode, setUseRecoveryCode] = useState(false);

  const handleBackToLogin = () => {
    setTwoFactorChallenge(null);
    setTwoFactorCode('');
    setUseRecoveryCode(false);
    setPassword('');
    setError(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    setError(null);

    if (isSetup && !isStrongPassword(password, username)) {
      setError('A senha deve atender a todos os requisitos de senha forte.');
      return;
    }

    if (isSetup && password !== confirmPassword) {
      setError('A confirmação de senha não confere.');
      return;
    }

    setSubmitting(true);
    try {
      const cleanUsername = username.trim();
      if (isSetup) {
        await setupInitialAdmin({ username: cleanUsername, fullName, email, password });
      } else {
        const result = await login(cleanUsername, password);
        if (result.requiresTwoFactor) {
          setTwoFactorChallenge(result);
          setTwoFactorCode('');
          setUseRecoveryCode(false);
          setPassword('');
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Falha ao autenticar.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleVerifyTwoFactor = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting || !twoFactorChallenge) return;
    setError(null);

    const cleaned = twoFactorCode.trim();
    if (!cleaned) {
      setError(
        useRecoveryCode
          ? 'Informe um código de recuperação no formato XXXX-XXXX.'
          : 'Informe o código de 6 dígitos do aplicativo autenticador.'
      );
      return;
    }

    setSubmitting(true);
    try {
      await verifyTwoFactorLogin(twoFactorChallenge.challengeToken, cleaned, useRecoveryCode);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Código de verificação inválido.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleCodeChange = (raw: string) => {
    if (useRecoveryCode) {
      const alnum = raw.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 8);
      setTwoFactorCode(alnum.length > 4 ? `${alnum.slice(0, 4)}-${alnum.slice(4)}` : alnum);
    } else {
      const digits = raw.replace(/\D/g, '').slice(0, 6);
      setTwoFactorCode(digits);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col px-6 py-6 sm:py-10">
      <div className="mx-auto w-full max-w-5xl flex items-center justify-between mb-6">
        <div className="flex items-center gap-3 text-slate-900 dark:text-white">
          <div className="h-9 w-9 rounded-lg bg-sky-700 text-white flex items-center justify-center">
            <Server className="h-5 w-5" />
          </div>
          <span className="text-xl font-bold tracking-tight font-display">SambaGuard</span>
        </div>

        <button
          type="button"
          onClick={onToggleTheme}
          aria-label={darkMode ? 'Ativar tema claro' : 'Ativar tema escuro'}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
        >
          {darkMode ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4 text-slate-600" />}
          {darkMode ? 'Tema claro' : 'Tema escuro'}
        </button>
      </div>

      <div className="flex-1 flex items-center">
        <div className="mx-auto w-full max-w-5xl grid grid-cols-1 lg:grid-cols-12 gap-12 items-stretch">
          {/* Left column: Architectural product summary */}
          <div className="lg:col-span-6 flex flex-col justify-between py-4">
            <div>
              <h1 className="text-3xl sm:text-4xl font-semibold tracking-tight text-slate-900 dark:text-white leading-tight">
                Administração centralizada de servidores Samba para Linux moderno.
              </h1>

              <p className="mt-4 text-base text-slate-600 dark:text-slate-400 leading-relaxed max-w-lg">
                Gerencie compartilhamentos SMB3, diretórios POSIX, matriz de permissões por usuário e grupo, perfis administrativos RBAC e monitoramento contínuo de logs em tempo real.
              </p>

              <dl className="mt-10 grid grid-cols-1 sm:grid-cols-2 gap-x-8 gap-y-6 border-t border-slate-200 dark:border-slate-800 pt-8">
                <div>
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    Sistemas homologados
                  </dt>
                  <dd className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Debian 13 (Trixie) · Ubuntu 26.04 LTS
                  </dd>
                </div>
                <div>
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    Controle de acesso
                  </dt>
                  <dd className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
                    RBAC + Autenticação 2FA (TOTP)
                  </dd>
                </div>
                <div>
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    Empacotamento
                  </dt>
                  <dd className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100 font-mono">
                    sambaguard-web (.deb / systemd)
                  </dd>
                </div>
                <div>
                  <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    Modo de execução atual
                  </dt>
                  <dd className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {status?.mode === 'system' ? 'Linux nativo (smbd/systemd)' : 'Ambiente local gerenciado'}
                  </dd>
                </div>
              </dl>
            </div>

            <p className="mt-10 text-xs text-slate-500 dark:text-slate-400">
              Autenticação com hash scrypt no servidor · 2FA TOTP local (RFC 6238) · Sessão assinada HMAC-SHA256.
            </p>
          </div>

          {/* Right column: Authentication, First-Run Claim, or Step 2 (2FA) */}
          <div className="lg:col-span-6 flex items-center">
            <div className="w-full bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-8">
              {twoFactorChallenge ? (
                <>
                  <div className="flex items-center gap-2.5 text-sky-700 dark:text-sky-400 text-sm font-medium">
                    <ShieldCheck className="h-4 w-4" />
                    <span>Etapa 2 de 2 — Verificação em dois fatores</span>
                  </div>

                  <h2 className="mt-3 text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
                    {useRecoveryCode ? 'Código de recuperação' : 'Código do autenticador'}
                  </h2>

                  <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
                    {useRecoveryCode ? (
                      <>
                        Informe um dos códigos de recuperação de uso único salvos ao ativar o 2FA
                        para <strong className="text-slate-900 dark:text-slate-100">{twoFactorChallenge.username}</strong>.
                      </>
                    ) : (
                      <>
                        Abra seu aplicativo autenticador (Google Authenticator, Authy, Bitwarden ou
                        similar) e digite o código de 6 dígitos para{' '}
                        <strong className="text-slate-900 dark:text-slate-100">{twoFactorChallenge.username}</strong>.
                      </>
                    )}
                  </p>

                  {error && (
                    <div
                      role="alert"
                      className="mt-5 rounded-lg border border-red-200 dark:border-red-900/70 bg-red-50 dark:bg-red-950/50 px-4 py-3 text-sm text-red-700 dark:text-red-300"
                    >
                      {error}
                    </div>
                  )}

                  <form onSubmit={handleVerifyTwoFactor} className="mt-6 space-y-4">
                    <div>
                      <label
                        htmlFor="auth-2fa-code"
                        className="block text-sm font-medium text-slate-700 dark:text-slate-300"
                      >
                        {useRecoveryCode ? 'Código de recuperação (XXXX-XXXX)' : 'Código de 6 dígitos'}
                      </label>
                      <input
                        id="auth-2fa-code"
                        type="text"
                        required
                        autoFocus
                        inputMode={useRecoveryCode ? 'text' : 'numeric'}
                        autoComplete="one-time-code"
                        autoCapitalize="characters"
                        autoCorrect="off"
                        spellCheck={false}
                        maxLength={useRecoveryCode ? 9 : 6}
                        value={twoFactorCode}
                        onChange={(e) => handleCodeChange(e.target.value)}
                        placeholder={useRecoveryCode ? 'XXXX-XXXX' : '000000'}
                        className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-4 py-3 text-center font-mono text-xl tracking-[0.25em] text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                      />
                      <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                        {useRecoveryCode
                          ? 'Cada código de recuperação só pode ser usado uma única vez.'
                          : 'Esta verificação expira em 5 minutos.'}
                      </p>
                    </div>

                    <button
                      type="submit"
                      disabled={submitting}
                      className="w-full rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-60 px-4 py-2.5 text-sm font-medium text-white transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-600 focus-visible:ring-offset-2 dark:focus-visible:ring-offset-slate-900 whitespace-nowrap"
                    >
                      {submitting ? 'Verificando...' : 'Verificar e entrar'}
                    </button>
                  </form>

                  <div className="mt-5 pt-4 border-t border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        setUseRecoveryCode((prev) => !prev);
                        setTwoFactorCode('');
                        setError(null);
                      }}
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline"
                    >
                      {useRecoveryCode ? (
                        <>
                          <Smartphone className="h-3.5 w-3.5" />
                          Usar código de 6 dígitos do autenticador
                        </>
                      ) : (
                        <>
                          <KeyRound className="h-3.5 w-3.5" />
                          Usar código de recuperação (XXXX-XXXX)
                        </>
                      )}
                    </button>

                    <button
                      type="button"
                      onClick={handleBackToLogin}
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"
                    >
                      <ArrowLeft className="h-3.5 w-3.5" />
                      Voltar ao login
                    </button>
                  </div>
                </>
              ) : (
                <>
                  <div className="flex items-center gap-2.5 text-sky-700 dark:text-sky-400 text-sm font-medium">
                    {isSetup ? <ShieldCheck className="h-4 w-4" /> : <Lock className="h-4 w-4" />}
                    <span>
                      {isSetup ? 'Primeiro acesso — Configurar administrador' : 'Acesso restrito ao painel'}
                    </span>
                  </div>

                  <h2 className="mt-3 text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
                    {isSetup ? 'Criar conta Super Administrador' : 'Entrar no SambaGuard'}
                  </h2>

                  <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
                    {isSetup
                      ? 'Nenhuma conta administrativa foi inicializada ainda. Defina o primeiro administrador para bloquear o bootstrap e liberar o painel.'
                      : 'Informe seu usuário e senha corporativos para acessar os módulos liberados ao seu perfil e grupo.'}
                  </p>

                  {sessionNotice && !isSetup && (
                    <div
                      role="status"
                      className="mt-5 flex items-start gap-2.5 rounded-lg border border-amber-200 dark:border-amber-900/70 bg-amber-50 dark:bg-amber-950/40 px-4 py-3 text-sm text-amber-800 dark:text-amber-200"
                    >
                      {sessionNotice.code === 'SESSION_IDLE_EXPIRED' ? (
                        <Clock className="h-4 w-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
                      ) : (
                        <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
                      )}
                      <div className="flex-1 min-w-0">
                        <div className="font-semibold text-xs uppercase tracking-wide text-amber-900 dark:text-amber-100">
                          {sessionNotice.code === 'SESSION_IDLE_EXPIRED'
                            ? 'Sessão encerrada por inatividade'
                            : sessionNotice.code === 'SESSION_LIMIT_EXCEEDED'
                              ? 'Limite de sessões simultâneas atingido'
                              : 'Sessão encerrada'}
                        </div>
                        <p className="mt-0.5 text-xs leading-relaxed">{sessionNotice.message}</p>
                      </div>
                      <button
                        type="button"
                        onClick={clearSessionNotice}
                        aria-label="Fechar aviso"
                        className="text-amber-700/70 hover:text-amber-900 dark:text-amber-300/70 dark:hover:text-amber-100 shrink-0"
                      >
                        <X className="h-4 w-4" />
                      </button>
                    </div>
                  )}

                  {error && (
                    <div
                      role="alert"
                      className="mt-5 rounded-lg border border-red-200 dark:border-red-900/70 bg-red-50 dark:bg-red-950/50 px-4 py-3 text-sm text-red-700 dark:text-red-300"
                    >
                      {error}
                    </div>
                  )}

                  <form onSubmit={handleSubmit} className="mt-6 space-y-4">
                    <div>
                      <label
                        htmlFor="auth-username"
                        className="block text-sm font-medium text-slate-700 dark:text-slate-300"
                      >
                        {isSetup ? 'Usuário' : 'Usuário (login) ou e-mail'}
                      </label>
                      <input
                        id="auth-username"
                        type="text"
                        required
                        autoComplete="username"
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        placeholder={isSetup ? 'ex.: admin' : 'ex.: joao.silva'}
                        className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                      />
                    </div>

                    {isSetup && (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                        <div>
                          <label
                            htmlFor="auth-fullname"
                            className="block text-sm font-medium text-slate-700 dark:text-slate-300"
                          >
                            Nome completo
                          </label>
                          <input
                            id="auth-fullname"
                            type="text"
                            required
                            value={fullName}
                            onChange={(e) => setFullName(e.target.value)}
                            className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                          />
                        </div>
                        <div>
                          <label
                            htmlFor="auth-email"
                            className="block text-sm font-medium text-slate-700 dark:text-slate-300"
                          >
                            E-mail
                          </label>
                          <input
                            id="auth-email"
                            type="email"
                            required
                            value={email}
                            onChange={(e) => setEmail(e.target.value)}
                            className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                          />
                        </div>
                      </div>
                    )}

                    <div>
                      <label
                        htmlFor="auth-password"
                        className="block text-sm font-medium text-slate-700 dark:text-slate-300"
                      >
                        Senha
                      </label>
                      <div className="relative mt-1.5">
                        <input
                          id="auth-password"
                          type={showPassword ? 'text' : 'password'}
                          required
                          minLength={isSetup ? 8 : 1}
                          autoComplete={isSetup ? 'new-password' : 'current-password'}
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          placeholder={isSetup ? 'Mínimo de 8 caracteres' : 'Digite sua senha'}
                          className="block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 pr-11 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPassword((v) => !v)}
                          aria-label={showPassword ? 'Ocultar senha' : 'Mostrar senha'}
                          className="absolute inset-y-0 right-0 flex items-center px-3 text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200"
                        >
                          {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                        </button>
                      </div>
                      {isSetup && <PasswordStrengthChecklist password={password} username={username} />}
                    </div>

                    {isSetup && (
                      <div>
                        <label
                          htmlFor="auth-confirm"
                          className="block text-sm font-medium text-slate-700 dark:text-slate-300"
                        >
                          Confirmar senha
                        </label>
                        <input
                          id="auth-confirm"
                          type={showPassword ? 'text' : 'password'}
                          required
                          minLength={8}
                          autoComplete="new-password"
                          value={confirmPassword}
                          onChange={(e) => setConfirmPassword(e.target.value)}
                          placeholder="Repita a senha escolhida"
                          className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                        />
                      </div>
                    )}

                    <button
                      type="submit"
                      disabled={submitting}
                      className="mt-2 w-full rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-60 px-4 py-2.5 text-sm font-medium text-white transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-600 focus-visible:ring-offset-2 dark:focus-visible:ring-offset-slate-900 whitespace-nowrap"
                    >
                      {submitting
                        ? 'Validando...'
                        : isSetup
                          ? 'Inicializar administrador e entrar'
                          : 'Entrar'}
                    </button>
                  </form>
                </>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
