import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  KeyRound,
  LogOut,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Smartphone,
  X,
} from 'lucide-react';
import type { AuthenticatedUser, TwoFactorSetupStartResponse } from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import { apiRequest } from '../../services/api';
import { copyTextToClipboard } from '../../utils/clipboard';

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString('pt-BR', {
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}

function formatBase32Groups(secret: string): string {
  return secret.replace(/(.{4})/g, '$1 ').trim();
}

function downloadRecoveryCodesFile(username: string, codes: string[]): void {
  const generatedAt = new Date().toLocaleString('pt-BR');
  const content = [
    'SambaGuard — Códigos de Recuperação 2FA (TOTP)',
    `Usuário: ${username}`,
    `Gerado em: ${generatedAt}`,
    '',
    'IMPORTANTE: Cada código abaixo só pode ser utilizado UMA única vez.',
    'Guarde este arquivo em um local seguro (ex.: cofre de senhas ou mídia offline).',
    '',
    ...codes.map((code, idx) => `${String(idx + 1).padStart(2, '0')}. ${code}`),
    '',
  ].join('\n');

  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `sambaguard-codigos-2fa-${username.replace(/[^a-zA-Z0-9._-]/g, '_')}.txt`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function TwoFactorModal({
  onClose,
  mandatory = false,
  onLogout,
}: {
  onClose: () => void;
  mandatory?: boolean;
  onLogout?: () => void;
}) {
  const { token, user, updateAuthSession } = useAuth();

  // Setup state (when 2FA is not yet enabled)
  const [setupData, setSetupData] = useState<TwoFactorSetupStartResponse | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [loadingSetup, setLoadingSetup] = useState(false);
  const [confirmCode, setConfirmCode] = useState('');
  const [copiedSecret, setCopiedSecret] = useState(false);

  // One-time recovery codes display (after activation or regeneration)
  const [freshRecoveryCodes, setFreshRecoveryCodes] = useState<string[] | null>(null);
  const [freshCodesContext, setFreshCodesContext] = useState<'activated' | 'regenerated'>('activated');
  const [copiedCodes, setCopiedCodes] = useState(false);

  // Active 2FA management sub-panels
  const [activeAction, setActiveAction] = useState<'none' | 'regenerate' | 'disable'>('none');
  const [actionPassword, setActionPassword] = useState('');
  const [actionCode, setActionCode] = useState('');
  const [disableUseRecovery, setDisableUseRecovery] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const isEnvAdmin = user?.id === 'env-super-admin';
  const isEnabled = Boolean(user?.twoFactorEnabled);
  const lockModal = mandatory && !isEnvAdmin && !isEnabled && !freshRecoveryCodes;

  const startSetup = useCallback(async () => {
    if (!token || isEnvAdmin) return;
    setLoadingSetup(true);
    setError(null);
    setSetupData(null);
    setQrDataUrl(null);
    setConfirmCode('');
    try {
      const res = await apiRequest<TwoFactorSetupStartResponse>('/api/auth/2fa/setup/start', {
        method: 'POST',
        token,
      });
      setSetupData(res);
      const QRCode = (await import('qrcode')).default;
      const dataUrl = await QRCode.toDataURL(res.otpauthUri, {
        width: 220,
        margin: 2,
        errorCorrectionLevel: 'M',
        color: {
          dark: '#0f172a',
          light: '#ffffff',
        },
      });
      setQrDataUrl(dataUrl);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Não foi possível iniciar a configuração do 2FA.');
    } finally {
      setLoadingSetup(false);
    }
  }, [token, isEnvAdmin]);

  useEffect(() => {
    if (!isEnabled && !isEnvAdmin && !freshRecoveryCodes) {
      void startSetup();
    }
  }, [isEnabled, isEnvAdmin, freshRecoveryCodes, startSetup]);

  const handleCopySecret = async () => {
    if (!setupData) return;
    const ok = await copyTextToClipboard(setupData.secret);
    if (ok) {
      setCopiedSecret(true);
      window.setTimeout(() => setCopiedSecret(false), 2000);
    } else {
      setError('Não foi possível copiar automaticamente. Selecione a chave manualmente.');
    }
  };

  const handleCopyAllCodes = async () => {
    if (!freshRecoveryCodes) return;
    const ok = await copyTextToClipboard(freshRecoveryCodes.join('\n'));
    if (ok) {
      setCopiedCodes(true);
      window.setTimeout(() => setCopiedCodes(false), 2000);
    } else {
      setError('Não foi possível copiar automaticamente. Utilize o botão de download (.txt).');
    }
  };

  const handleConfirmSetup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || submitting) return;
    setError(null);
    const digits = confirmCode.replace(/\D/g, '');
    if (digits.length !== 6) {
      setError('Digite o código de 6 dígitos exibido no seu aplicativo autenticador.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await apiRequest<{
        ok: boolean;
        user: AuthenticatedUser;
        recoveryCodes: string[];
      }>('/api/auth/2fa/setup/confirm', {
        method: 'POST',
        token,
        body: { code: digits },
      });
      updateAuthSession(res.user);
      setFreshCodesContext('activated');
      setFreshRecoveryCodes(res.recoveryCodes);
      setSetupData(null);
      setQrDataUrl(null);
      setConfirmCode('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Código inválido. Tente novamente.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleRegenerateCodes = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || submitting) return;
    setError(null);
    setNotice(null);

    const digits = actionCode.replace(/\D/g, '');
    if (!actionPassword) {
      setError('Informe sua senha atual.');
      return;
    }
    if (digits.length !== 6) {
      setError('Informe o código de 6 dígitos do aplicativo autenticador.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await apiRequest<{
        ok: boolean;
        user: AuthenticatedUser;
        recoveryCodes: string[];
      }>('/api/auth/2fa/recovery-codes/regenerate', {
        method: 'POST',
        token,
        body: { currentPassword: actionPassword, code: digits },
      });
      updateAuthSession(res.user);
      setFreshCodesContext('regenerated');
      setFreshRecoveryCodes(res.recoveryCodes);
      setActiveAction('none');
      setActionPassword('');
      setActionCode('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Falha ao gerar novos códigos de recuperação.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDisableTwoFactor = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || submitting) return;
    setError(null);
    setNotice(null);

    if (!actionPassword || !actionCode.trim()) {
      setError('Informe sua senha atual e o código de verificação.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await apiRequest<{
        ok: boolean;
        token: string;
        user: AuthenticatedUser;
      }>('/api/auth/2fa/disable', {
        method: 'POST',
        token,
        body: {
          currentPassword: actionPassword,
          code: actionCode.trim(),
          useRecoveryCode: disableUseRecovery,
        },
      });
      updateAuthSession(res.user, res.token);
      setActiveAction('none');
      setActionPassword('');
      setActionCode('');
      setDisableUseRecovery(false);
      setNotice('Autenticação em dois fatores desativada com sucesso.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Falha ao desativar a autenticação em dois fatores.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDisableCodeChange = (raw: string) => {
    if (disableUseRecovery) {
      const alnum = raw.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 8);
      setActionCode(alnum.length > 4 ? `${alnum.slice(0, 4)}-${alnum.slice(4)}` : alnum);
    } else {
      setActionCode(raw.replace(/\D/g, '').slice(0, 6));
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4 overflow-y-auto"
      role="dialog"
      aria-modal="true"
      aria-labelledby="twofa-modal-title"
    >
      <div className="w-full max-w-lg my-auto rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <div className="h-8 w-8 rounded-lg bg-sky-100 dark:bg-sky-900/40 text-sky-700 dark:text-sky-400 flex items-center justify-center">
              <ShieldCheck className="h-4 w-4" />
            </div>
            <div>
              <h3
                id="twofa-modal-title"
                className="text-base font-semibold text-slate-900 dark:text-white"
              >
                Autenticação em dois fatores (2FA)
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                TOTP local compatível com Google Authenticator, Authy e Bitwarden
              </p>
            </div>
          </div>
          {!lockModal && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Fechar"
              className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>

        <div className="p-6 space-y-5 max-h-[82vh] overflow-y-auto">
          {lockModal && (
            <div className="rounded-lg border border-amber-200 dark:border-amber-800/70 bg-amber-50 dark:bg-amber-950/40 px-3.5 py-3 text-xs text-amber-900 dark:text-amber-200 flex items-start gap-2.5">
              <ShieldAlert className="h-4 w-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
              <div className="leading-relaxed">
                <strong className="block font-semibold">2FA obrigatório para administradores</strong>
                A política global de segurança do servidor exige autenticação em dois fatores ativa
                para contas administrativas. Conclua a ativação abaixo para liberar o acesso ao
                painel.
              </div>
            </div>
          )}
          {error && (
            <div
              role="alert"
              className="rounded-lg border border-red-200 dark:border-red-900/70 bg-red-50 dark:bg-red-950/50 px-3.5 py-2.5 text-xs text-red-700 dark:text-red-300"
            >
              {error}
            </div>
          )}

          {notice && (
            <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/70 bg-emerald-50 dark:bg-emerald-950/40 px-3.5 py-2.5 text-xs text-emerald-800 dark:text-emerald-300">
              {notice}
            </div>
          )}

          {/* Case 0: ENV admin account */}
          {isEnvAdmin ? (
            <div className="rounded-lg border border-amber-200 dark:border-amber-800/60 bg-amber-50 dark:bg-amber-950/30 p-4 text-sm text-amber-900 dark:text-amber-200">
              Esta sessão utiliza credenciais definidas por variável de ambiente do servidor e não
              possui armazenamento persistente para 2FA. Para usar 2FA, acesse com uma conta
              cadastrada em <strong>Acesso ao Painel</strong>.
            </div>
          ) : freshRecoveryCodes ? (
            /* Case 1: One-Time Display of 8 Recovery Codes */
            <div className="space-y-4">
              <div className="rounded-lg border border-emerald-200 dark:border-emerald-800/60 bg-emerald-50 dark:bg-emerald-950/30 p-4">
                <div className="flex items-start gap-2.5">
                  <ShieldCheck className="h-5 w-5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                  <div>
                    <p className="text-sm font-semibold text-emerald-900 dark:text-emerald-200">
                      {freshCodesContext === 'activated'
                        ? '2FA ativado com sucesso!'
                        : 'Novos códigos de recuperação gerados!'}
                    </p>
                    <p className="mt-1 text-xs text-emerald-800 dark:text-emerald-300 leading-relaxed">
                      Guarde estes 8 códigos de uso único em um local seguro. Eles permitem acessar
                      sua conta caso você perca o celular ou troque de dispositivo.{' '}
                      <strong>Estes códigos não serão exibidos novamente.</strong>
                    </p>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 p-4">
                {freshRecoveryCodes.map((code) => (
                  <div
                    key={code}
                    className="rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3 py-2 text-center font-mono text-sm font-semibold tracking-wider text-slate-900 dark:text-slate-100 select-all"
                  >
                    {code}
                  </div>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  type="button"
                  onClick={handleCopyAllCodes}
                  className="flex-1 inline-flex items-center justify-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors"
                >
                  {copiedCodes ? (
                    <>
                      <Check className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                      Códigos copiados
                    </>
                  ) : (
                    <>
                      <Copy className="h-4 w-4" />
                      Copiar todos
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => downloadRecoveryCodesFile(user?.username || 'usuario', freshRecoveryCodes)}
                  className="flex-1 inline-flex items-center justify-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors"
                >
                  <Download className="h-4 w-4" />
                  Baixar (.txt)
                </button>
              </div>

              <div className="pt-2 flex justify-end">
                <button
                  type="button"
                  onClick={() => {
                    setFreshRecoveryCodes(null);
                    onClose();
                  }}
                  className="w-full sm:w-auto rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-sm font-medium text-white transition-colors"
                >
                  Já guardei meus códigos — Concluir
                </button>
              </div>
            </div>
          ) : isEnabled ? (
            /* Case 2: 2FA Already Enabled — Management View */
            <div className="space-y-4">
              <div className="rounded-lg border border-emerald-200 dark:border-emerald-800/60 bg-emerald-50/70 dark:bg-emerald-950/30 p-4">
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <ShieldCheck className="h-5 w-5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                    <div>
                      <p className="text-sm font-semibold text-slate-900 dark:text-white">
                        Proteção 2FA ativa
                      </p>
                      <p className="text-xs text-slate-600 dark:text-slate-400">
                        Ativado em {formatDateTime(user?.twoFactorEnabledAt)}
                      </p>
                    </div>
                  </div>
                  <span className="inline-flex items-center rounded-md bg-emerald-100 dark:bg-emerald-900/50 px-2.5 py-1 text-xs font-semibold text-emerald-800 dark:text-emerald-300">
                    2FA ativo
                  </span>
                </div>

                <div className="mt-3 pt-3 border-t border-emerald-200/70 dark:border-emerald-800/40 flex items-center justify-between text-xs">
                  <span className="text-slate-600 dark:text-slate-300">
                    Códigos de recuperação disponíveis:
                  </span>
                  <span
                    className={`font-semibold ${
                      (user?.twoFactorRecoveryCodesRemaining ?? 0) <= 2
                        ? 'text-amber-700 dark:text-amber-400'
                        : 'text-slate-900 dark:text-white'
                    }`}
                  >
                    {user?.twoFactorRecoveryCodesRemaining ?? 0} de 8 restantes
                  </span>
                </div>
              </div>

              {(user?.twoFactorRecoveryCodesRemaining ?? 0) <= 2 && (
                <div className="rounded-lg border border-amber-200 dark:border-amber-800/60 bg-amber-50 dark:bg-amber-950/30 px-3.5 py-2.5 text-xs text-amber-800 dark:text-amber-300 flex items-start gap-2">
                  <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                  <span>
                    Você tem poucos códigos de recuperação restantes. Recomendamos gerar um novo
                    conjunto abaixo.
                  </span>
                </div>
              )}

              {/* Action switcher */}
              {activeAction === 'none' && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      setActiveAction('regenerate');
                      setActionPassword('');
                      setActionCode('');
                      setError(null);
                      setNotice(null);
                    }}
                    className="inline-flex items-center justify-center gap-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-3.5 py-2.5 text-xs font-medium text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors"
                  >
                    <RefreshCw className="h-4 w-4 text-sky-600 dark:text-sky-400" />
                    Gerar novos códigos de recuperação
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setActiveAction('disable');
                      setActionPassword('');
                      setActionCode('');
                      setDisableUseRecovery(false);
                      setError(null);
                      setNotice(null);
                    }}
                    className="inline-flex items-center justify-center gap-2 rounded-lg border border-red-200 dark:border-red-900/70 bg-red-50/70 dark:bg-red-950/30 px-3.5 py-2.5 text-xs font-medium text-red-700 dark:text-red-300 hover:bg-red-100 dark:hover:bg-red-950/60 transition-colors"
                  >
                    <ShieldOff className="h-4 w-4" />
                    Desativar 2FA
                  </button>
                </div>
              )}

              {/* Regenerate recovery codes form */}
              {activeAction === 'regenerate' && (
                <form
                  onSubmit={handleRegenerateCodes}
                  className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50/80 dark:bg-slate-950/60 p-4 space-y-3"
                >
                  <div className="flex items-center justify-between">
                    <h4 className="text-sm font-semibold text-slate-900 dark:text-white">
                      Gerar 8 novos códigos de recuperação
                    </h4>
                    <button
                      type="button"
                      onClick={() => {
                        setActiveAction('none');
                        setError(null);
                      }}
                      className="text-xs text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
                    >
                      Cancelar
                    </button>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    Os códigos de recuperação antigos serão invalidados imediatamente. Confirme sua
                    senha atual e um código do autenticador.
                  </p>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Senha atual
                    </label>
                    <input
                      type="password"
                      required
                      autoComplete="current-password"
                      value={actionPassword}
                      onChange={(e) => setActionPassword(e.target.value)}
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Código de 6 dígitos do autenticador
                    </label>
                    <input
                      type="text"
                      required
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      maxLength={6}
                      value={actionCode}
                      onChange={(e) => setActionCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                      placeholder="000000"
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 font-mono text-sm tracking-[0.2em] text-slate-900 dark:text-slate-100"
                    />
                  </div>
                  <div className="flex justify-end gap-2 pt-1">
                    <button
                      type="submit"
                      disabled={submitting}
                      className="rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-60 px-4 py-2 text-xs font-medium text-white"
                    >
                      {submitting ? 'Gerando...' : 'Confirmar e gerar novos códigos'}
                    </button>
                  </div>
                </form>
              )}

              {/* Disable 2FA form */}
              {activeAction === 'disable' && (
                <form
                  onSubmit={handleDisableTwoFactor}
                  className="rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50/40 dark:bg-red-950/20 p-4 space-y-3"
                >
                  <div className="flex items-center justify-between">
                    <h4 className="text-sm font-semibold text-red-800 dark:text-red-300 flex items-center gap-1.5">
                      <ShieldAlert className="h-4 w-4" />
                      Desativar autenticação em dois fatores
                    </h4>
                    <button
                      type="button"
                      onClick={() => {
                        setActiveAction('none');
                        setError(null);
                      }}
                      className="text-xs text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
                    >
                      Cancelar
                    </button>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    Ao desativar o 2FA, o login passará a exigir apenas usuário e senha. Outras
                    sessões abertas desta conta serão encerradas.
                  </p>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Senha atual
                    </label>
                    <input
                      type="password"
                      required
                      autoComplete="current-password"
                      value={actionPassword}
                      onChange={(e) => setActionPassword(e.target.value)}
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
                    />
                  </div>
                  <div>
                    <div className="flex items-center justify-between">
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                        {disableUseRecovery
                          ? 'Código de recuperação (XXXX-XXXX)'
                          : 'Código de 6 dígitos do autenticador'}
                      </label>
                      <button
                        type="button"
                        onClick={() => {
                          setDisableUseRecovery((prev) => !prev);
                          setActionCode('');
                        }}
                        className="text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline"
                      >
                        {disableUseRecovery ? 'Usar código TOTP' : 'Usar código de recuperação'}
                      </button>
                    </div>
                    <input
                      type="text"
                      required
                      inputMode={disableUseRecovery ? 'text' : 'numeric'}
                      autoComplete="one-time-code"
                      maxLength={disableUseRecovery ? 9 : 6}
                      value={actionCode}
                      onChange={(e) => handleDisableCodeChange(e.target.value)}
                      placeholder={disableUseRecovery ? 'XXXX-XXXX' : '000000'}
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 font-mono text-sm tracking-[0.2em] text-slate-900 dark:text-slate-100"
                    />
                  </div>
                  <div className="flex justify-end gap-2 pt-1">
                    <button
                      type="submit"
                      disabled={submitting}
                      className="rounded-lg bg-red-700 hover:bg-red-800 disabled:opacity-60 px-4 py-2 text-xs font-medium text-white"
                    >
                      {submitting ? 'Desativando...' : 'Confirmar desativação do 2FA'}
                    </button>
                  </div>
                </form>
              )}
            </div>
          ) : (
            /* Case 3: Setup Flow (QR Code + Manual Base32 + 6-digit Confirm) */
            <div className="space-y-5">
              <div className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed space-y-1">
                <p>
                  <strong className="text-slate-800 dark:text-slate-200">1.</strong> Abra seu
                  aplicativo autenticador (Google Authenticator, Authy, Microsoft Authenticator ou
                  Bitwarden) e escaneie o QR Code abaixo.
                </p>
                <p>
                  <strong className="text-slate-800 dark:text-slate-200">2.</strong> Digite o código
                  de 6 dígitos gerado pelo app para confirmar e ativar o 2FA.
                </p>
              </div>

              {loadingSetup ? (
                <div className="py-10 text-center text-sm text-slate-500 dark:text-slate-400">
                  Gerando chave secreta TOTP localmente...
                </div>
              ) : setupData && qrDataUrl ? (
                <>
                  <div className="flex flex-col sm:flex-row items-center gap-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 p-4">
                    <div className="rounded-lg bg-white p-2.5 border border-slate-200 shadow-xs shrink-0">
                      <img
                        src={qrDataUrl}
                        alt="QR Code para configurar autenticação em dois fatores"
                        width={180}
                        height={180}
                        className="block rounded"
                      />
                    </div>
                    <div className="min-w-0 flex-1 space-y-2.5 text-center sm:text-left">
                      <div className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200">
                        <Smartphone className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                        Chave manual (Base32)
                      </div>
                      <p className="text-xs text-slate-500 dark:text-slate-400">
                        Se não puder usar a câmera, adicione a conta manualmente no autenticador com
                        esta chave:
                      </p>
                      <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 font-mono text-xs font-semibold tracking-wider text-slate-900 dark:text-slate-100 break-all select-all">
                        {formatBase32Groups(setupData.secret)}
                      </div>
                      <div className="flex items-center justify-center sm:justify-start gap-2">
                        <button
                          type="button"
                          onClick={handleCopySecret}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700"
                        >
                          {copiedSecret ? (
                            <>
                              <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                              Copiada
                            </>
                          ) : (
                            <>
                              <Copy className="h-3.5 w-3.5" />
                              Copiar chave
                            </>
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => void startSetup()}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-700"
                        >
                          <RefreshCw className="h-3.5 w-3.5" />
                          Gerar novo QR
                        </button>
                      </div>
                    </div>
                  </div>

                  <form onSubmit={handleConfirmSetup} className="space-y-3">
                    <div>
                      <label
                        htmlFor="setup-2fa-code"
                        className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                      >
                        Código de confirmação (6 dígitos)
                      </label>
                      <input
                        id="setup-2fa-code"
                        type="text"
                        required
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        maxLength={6}
                        value={confirmCode}
                        onChange={(e) => setConfirmCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                        placeholder="000000"
                        className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-4 py-2.5 text-center font-mono text-lg tracking-[0.28em] text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                      />
                    </div>
                    <div className="flex items-center justify-end gap-2 pt-1">
                      {lockModal ? (
                        onLogout && (
                          <button
                            type="button"
                            onClick={onLogout}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                          >
                            <LogOut className="h-3.5 w-3.5" />
                            Sair da conta
                          </button>
                        )
                      ) : (
                        <button
                          type="button"
                          onClick={onClose}
                          className="rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                        >
                          Cancelar
                        </button>
                      )}
                      <button
                        type="submit"
                        disabled={submitting || confirmCode.length !== 6}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-50 px-4 py-2 text-xs font-medium text-white transition-colors"
                      >
                        <KeyRound className="h-3.5 w-3.5" />
                        {submitting ? 'Confirmando...' : 'Ativar 2FA e gerar códigos'}
                      </button>
                    </div>
                  </form>
                </>
              ) : (
                <div className="text-center py-6">
                  <button
                    type="button"
                    onClick={() => void startSetup()}
                    className="rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-xs font-medium text-white"
                  >
                    Tentar gerar QR Code novamente
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
