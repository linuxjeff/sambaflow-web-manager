import React, { useState } from 'react';
import { Eye, EyeOff, KeyRound, LogOut, Moon, Server, Sun } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { isStrongPassword, PasswordStrengthChecklist } from './PasswordStrengthChecklist';

export function ForcePasswordChangeView({
  darkMode,
  onToggleTheme,
}: {
  darkMode: boolean;
  onToggleTheme: () => void;
}) {
  const { user, changePassword, logout } = useAuth();
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPasswords, setShowPasswords] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!user) return null;

  const strongEnough = isStrongPassword(newPassword, user.username);
  const reasonExpired = user.passwordExpired && !user.mustChangePassword;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    setError(null);

    if (!strongEnough) {
      setError('A nova senha não atende a todos os requisitos de senha forte.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('A confirmação da nova senha não confere.');
      return;
    }

    setSubmitting(true);
    try {
      await changePassword(currentPassword, newPassword);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Não foi possível atualizar a senha.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col justify-center px-6 py-12">
      <div className="mx-auto w-full max-w-lg">
        <div className="flex items-center justify-between mb-6">
          <div className="flex items-center gap-2.5 text-slate-900 dark:text-white">
            <div className="h-8 w-8 rounded-lg bg-sky-700 text-white flex items-center justify-center">
              <Server className="h-4 w-4" />
            </div>
            <span className="text-base font-bold tracking-tight font-display">SambaGuard</span>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onToggleTheme}
              aria-label={darkMode ? 'Ativar tema claro' : 'Ativar tema escuro'}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              {darkMode ? <Sun className="h-3.5 w-3.5 text-amber-400" /> : <Moon className="h-3.5 w-3.5" />}
              {darkMode ? 'Tema claro' : 'Tema escuro'}
            </button>

            <button
              type="button"
              onClick={() => void logout()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sair
            </button>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8">
          <div className="flex items-center gap-2 text-amber-700 dark:text-amber-400 text-xs font-medium">
            <KeyRound className="h-4 w-4 shrink-0" />
            <span>
              {reasonExpired
                ? 'Senha expirada — renovação obrigatória'
                : 'Primeiro acesso — definição obrigatória de senha'}
            </span>
          </div>

          <h1 className="mt-3 text-2xl font-semibold tracking-tight text-slate-900 dark:text-white">
            Atualize sua senha para continuar
          </h1>

          <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
            Conta <span className="font-mono font-medium text-slate-900 dark:text-slate-200">{user.username}</span>{' '}
            ·{' '}
            {reasonExpired
              ? `Sua senha atingiu o prazo de validade de ${user.passwordMaxAgeDays} dias.`
              : 'Por política de segurança, é obrigatório cadastrar uma senha pessoal forte antes de acessar o painel.'}
          </p>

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
                htmlFor="force-current-pwd"
                className="block text-sm font-medium text-slate-700 dark:text-slate-300"
              >
                Senha atual / temporária
              </label>
              <div className="relative mt-1.5">
                <input
                  id="force-current-pwd"
                  type={showPasswords ? 'text' : 'password'}
                  required
                  autoComplete="current-password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className="block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 pr-11 text-sm text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                />
                <button
                  type="button"
                  onClick={() => setShowPasswords((v) => !v)}
                  aria-label={showPasswords ? 'Ocultar senhas' : 'Mostrar senhas'}
                  className="absolute inset-y-0 right-0 flex items-center px-3 text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200"
                >
                  {showPasswords ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            <div>
              <label
                htmlFor="force-new-pwd"
                className="block text-sm font-medium text-slate-700 dark:text-slate-300"
              >
                Nova senha forte
              </label>
              <input
                id="force-new-pwd"
                type={showPasswords ? 'text' : 'password'}
                required
                minLength={8}
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="Mínimo 8 caracteres com maiúscula, minúscula, número e símbolo"
                className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
              />
              <PasswordStrengthChecklist password={newPassword} username={user.username} />
            </div>

            <div>
              <label
                htmlFor="force-confirm-pwd"
                className="block text-sm font-medium text-slate-700 dark:text-slate-300"
              >
                Confirmar nova senha
              </label>
              <input
                id="force-confirm-pwd"
                type={showPasswords ? 'text' : 'password'}
                required
                minLength={8}
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
              />
            </div>

            <div className="pt-2">
              <button
                type="submit"
                disabled={submitting || !strongEnough}
                className="w-full rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-50 px-4 py-2.5 text-sm font-medium text-white transition-colors"
              >
                {submitting ? 'Salvando nova senha...' : 'Salvar nova senha e acessar painel'}
              </button>
            </div>
          </form>

          <p className="mt-5 text-xs text-slate-500 dark:text-slate-400">
            Política configurada para sua conta:{' '}
            {user.passwordMaxAgeDays > 0
              ? `expiração a cada ${user.passwordMaxAgeDays} dias.`
              : 'sem expiração periódica.'}
          </p>
        </div>
      </div>
    </div>
  );
}
