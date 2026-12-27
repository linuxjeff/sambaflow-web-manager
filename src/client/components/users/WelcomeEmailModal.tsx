import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  Mail,
  X,
} from 'lucide-react';
import { copyTextToClipboard } from '../../utils/clipboard';
import { generateStrongPassword } from '../auth/PasswordStrengthChecklist';

export type WelcomeEmailTwoFactorState = 'enabled' | 'required' | 'optional';

export interface WelcomeEmailTarget {
  id: string;
  username: string;
  displayName: string;
  roleLabel: string;
  mustChangePassword: boolean;
  twoFactorState: WelcomeEmailTwoFactorState;
  isCurrentUser: boolean;
  canResetPassword: boolean;
  accessibleShares?: string[];
}

type CopySlot = 'subject' | 'body' | 'all' | null;

export function resolveSystemAccessUrl(activeMdnsUrl?: string | null): string {
  const candidate = (activeMdnsUrl || '').trim();
  if (candidate.startsWith('https://') || candidate.startsWith('http://')) {
    return candidate.replace(/\/+$/, '');
  }
  if (typeof window !== 'undefined' && window.location?.origin) {
    return window.location.origin.replace(/\/+$/, '');
  }
  return 'http://sambaguard.local';
}

export function WelcomeEmailModal({
  target,
  tempPassword,
  accessUrl,
  systemName = 'SambaGuard',
  onGenerateTempPassword,
  onClose,
}: {
  target: WelcomeEmailTarget;
  tempPassword?: string;
  accessUrl: string;
  systemName?: string;
  onGenerateTempPassword?: (newPassword: string) => Promise<void>;
  onClose: () => void;
}) {
  const [copiedSlot, setCopiedSlot] = useState<CopySlot>(null);
  const [clipboardError, setClipboardError] = useState<string | null>(null);
  const [generating, setGenerating] = useState(false);
  const [generateError, setGenerateError] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const subject = useMemo(
    () => `Acesso ao Sistema ${systemName} (@${target.username})`,
    [systemName, target.username]
  );

  const body = useMemo(() => {
    const displayName = target.displayName.trim() || target.username;
    const passwordDisplay = tempPassword
      ? tempPassword
      : '[informe a senha definida ou gere uma nova senha temporária]';

    const sharesLine =
      target.accessibleShares && target.accessibleShares.length > 0
        ? `\nPastas liberadas: ${target.accessibleShares.map((s) => `[${s}]`).join(', ')}`
        : '';

    const passwordStep =
      Boolean(tempPassword) || target.mustChangePassword
        ? 'No primeiro acesso, o sistema solicitará automaticamente que você defina uma nova senha pessoal forte.'
        : 'Caso deseje alterar sua senha a qualquer momento, acesse a opção "Alterar minha senha" no menu lateral do usuário.';

    let twoFactorStep: string;
    if (target.twoFactorState === 'enabled') {
      twoFactorStep =
        'Autenticação em dois fatores (2FA): já está ativa para esta conta. Tenha seu aplicativo autenticador em mãos ao fazer login.';
    } else if (target.twoFactorState === 'required') {
      twoFactorStep =
        'Autenticação em dois fatores (2FA): obrigatória no primeiro acesso. Após entrar, o sistema exibirá um QR Code para configurar seu aplicativo autenticador (Google Authenticator, Authy, Microsoft Authenticator, etc.) e gerará códigos de recuperação — guarde-os em local seguro.';
    } else {
      twoFactorStep =
        'Autenticação em dois fatores (2FA): recomendamos ativar o 2FA após o login, pela opção "Autenticação 2FA" no menu lateral, para maior proteção da sua conta.';
    }

    return [
      `Olá, ${displayName}!`,
      '',
      `Seu acesso ao sistema ${systemName} foi configurado com o perfil "${target.roleLabel}".${sharesLine}`,
      '',
      'DADOS DE ACESSO',
      '---------------',
      `Link do sistema: ${accessUrl}`,
      `Usuário: ${target.username}`,
      `Senha temporária: ${passwordDisplay}`,
      '',
      'PRIMEIROS PASSOS',
      '----------------',
      '1. Acesse o link acima e entre utilizando o usuário e a senha informados.',
      `2. ${passwordStep}`,
      `3. ${twoFactorStep}`,
      '',
      'DICA DE SEGURANÇA',
      '-----------------',
      'Não compartilhe sua senha com terceiros e apague esta mensagem após concluir seu primeiro acesso.',
    ].join('\n');
  }, [target, tempPassword, accessUrl, systemName]);

  const handleCopy = async (slot: Exclude<CopySlot, null>, text: string) => {
    setClipboardError(null);
    const ok = await copyTextToClipboard(text);
    if (!ok) {
      setClipboardError(
        'Não foi possível copiar automaticamente pela área de transferência. Clique no campo desejado para selecionar o texto e pressione Ctrl+C (ou Cmd+C).'
      );
      return;
    }

    setCopiedSlot(slot);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedSlot(null);
      copyTimerRef.current = null;
    }, 2400);
  };

  const handleGenerateClick = async () => {
    if (!onGenerateTempPassword || generating) return;
    setGenerating(true);
    setGenerateError(null);
    try {
      const nextPassword = generateStrongPassword(12, target.username);
      await onGenerateTempPassword(nextPassword);
    } catch (err) {
      setGenerateError(
        err instanceof Error
          ? err.message
          : 'Não foi possível gerar uma nova senha temporária.'
      );
    } finally {
      setGenerating(false);
    }
  };

  const canGenerateHere = Boolean(
    !tempPassword && !target.isCurrentUser && target.canResetPassword && onGenerateTempPassword
  );

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="welcome-email-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-3 sm:p-4 overflow-y-auto"
    >
      <div className="w-full max-w-2xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl my-4 flex flex-col max-h-[92vh]">
        {/* Header */}
        <div className="flex items-start justify-between gap-4 px-6 py-4 border-b border-slate-200 dark:border-slate-800 shrink-0">
          <div className="flex items-start gap-3 min-w-0">
            <div className="h-9 w-9 rounded-lg bg-sky-100 dark:bg-sky-950/60 text-sky-700 dark:text-sky-400 flex items-center justify-center shrink-0">
              <Mail className="h-5 w-5" />
            </div>
            <div className="min-w-0">
              <h3
                id="welcome-email-modal-title"
                className="text-base font-semibold text-slate-900 dark:text-white"
              >
                E-mail de Acesso Pronto para Enviar
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 truncate">
                {target.displayName} (<span className="font-mono">@{target.username}</span>) ·{' '}
                {target.roleLabel}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Fechar modal de e-mail"
            className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 p-1"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="p-6 space-y-4 overflow-y-auto flex-1">
          {/* Contextual Security Banner */}
          {tempPassword ? (
            <div className="flex items-start gap-2.5 rounded-lg border border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/40 px-4 py-3 text-xs text-emerald-800 dark:text-emerald-300">
              <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
              <div>
                <span className="font-semibold block">
                  Senha temporária incluída na mensagem abaixo.
                </span>
                <span className="block mt-0.5 opacity-90">
                  Por segurança, esta senha fica apenas na memória da sessão atual e desaparecerá ao
                  recarregar a página.
                </span>
              </div>
            </div>
          ) : (
            <div className="rounded-lg border border-amber-200 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/40 px-4 py-3 text-xs text-amber-900 dark:text-amber-300 space-y-2.5">
              <div className="flex items-start gap-2.5">
                <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                <div>
                  <span className="font-semibold block">
                    Senha anterior indisponível para exibição.
                  </span>
                  <span className="block mt-0.5 opacity-90">
                    Por segurança, senhas já cadastradas nunca são armazenadas em texto puro e não
                    podem ser recuperadas.
                    {canGenerateHere
                      ? ' Você pode gerar uma nova senha temporária agora para preencher o e-mail automaticamente.'
                      : ''}
                  </span>
                </div>
              </div>

              {canGenerateHere && (
                <div className="pl-6">
                  <button
                    type="button"
                    disabled={generating}
                    onClick={() => void handleGenerateClick()}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 disabled:opacity-60 px-3 py-1.5 text-xs font-medium text-white"
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    {generating ? 'Gerando nova senha...' : 'Gerar nova senha temporária'}
                  </button>
                </div>
              )}
            </div>
          )}

          {generateError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 px-3.5 py-2.5 text-xs text-red-700 dark:text-red-300"
            >
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{generateError}</span>
            </div>
          )}

          {clipboardError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-amber-200 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/40 px-3.5 py-2.5 text-xs text-amber-800 dark:text-amber-300"
            >
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{clipboardError}</span>
            </div>
          )}

          {/* Subject Field */}
          <div className="space-y-1.5">
            <label
              htmlFor="welcome-email-subject"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Assunto
            </label>
            <div className="flex items-center gap-2">
              <input
                id="welcome-email-subject"
                type="text"
                readOnly
                value={subject}
                onFocus={(e) => e.currentTarget.select()}
                className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs font-medium text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => void handleCopy('subject', subject)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                {copiedSlot === 'subject' ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                    Copiado!
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    Copiar assunto
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Body Field */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <label
                htmlFor="welcome-email-body"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Corpo do e-mail
              </label>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">
                Clique no campo para selecionar tudo
              </span>
            </div>
            <textarea
              id="welcome-email-body"
              readOnly
              rows={15}
              value={body}
              onFocus={(e) => e.currentTarget.select()}
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 p-3.5 font-mono text-xs leading-relaxed text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none resize-y"
            />
          </div>
        </div>

        {/* Footer Actions */}
        <div className="flex flex-wrap items-center justify-end gap-2.5 px-6 py-4 border-t border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30 shrink-0 rounded-b-xl">
          <button
            type="button"
            onClick={() => void handleCopy('all', `Assunto: ${subject}\n\n${body}`)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            {copiedSlot === 'all' ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                Copiado!
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                Copiar assunto + texto
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => void handleCopy('body', body)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-xs font-medium text-white whitespace-nowrap"
          >
            {copiedSlot === 'body' ? (
              <>
                <Check className="h-3.5 w-3.5" />
                Copiado!
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                Copiar texto do e-mail
              </>
            )}
          </button>

          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            Fechar
          </button>
        </div>
      </div>
    </div>
  );
}
