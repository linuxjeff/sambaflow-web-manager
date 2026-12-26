import React, { Suspense, lazy, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Archive,
  CheckCircle2,
  FolderDown,
  FolderOpen,
  HardDrive,
  HelpCircle,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Server,
  Settings,
  Shield,
  ShieldCheck,
  Sun,
  Users,
  X,
} from 'lucide-react';
import type { PermissionKey } from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import {
  isStrongPassword,
  PasswordStrengthChecklist,
} from '../auth/PasswordStrengthChecklist';
import type { NavSection } from '../dashboard/OverviewView';

const TwoFactorModal = lazy(() =>
  import('../auth/TwoFactorModal').then((m) => ({ default: m.TwoFactorModal }))
);

interface NavItem {
  id: NavSection;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  requiredPermission?: PermissionKey;
  adminOnly?: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Visão Geral', icon: LayoutDashboard, adminOnly: true },
  {
    id: 'files',
    label: 'Arquivos Web',
    icon: FolderDown,
    requiredPermission: 'files:access',
  },
  { id: 'shares', label: 'Compartilhamentos', icon: HardDrive, requiredPermission: 'shares:read' },
  {
    id: 'directories',
    label: 'Diretórios POSIX',
    icon: FolderOpen,
    requiredPermission: 'directories:browse',
  },
  { id: 'samba-users', label: 'Usuários e Permissões', icon: Users, requiredPermission: 'users:read' },
  { id: 'logs', label: 'Logs em Tempo Real', icon: Activity, requiredPermission: 'logs:read' },
  { id: 'rbac', label: 'Acesso e Perfis RBAC', icon: Shield, requiredPermission: 'rbac:manage' },
  {
    id: 'backup',
    label: 'Backup e Restauração',
    icon: Archive,
    requiredPermission: 'rbac:manage',
  },
  {
    id: 'tls',
    label: 'Certificado HTTPS',
    icon: ShieldCheck,
    requiredPermission: 'service:control',
  },
  {
    id: 'system-settings',
    label: 'Configurações do Sistema',
    icon: Settings,
    requiredPermission: 'service:control',
  },
  {
    id: 'help',
    label: 'Ajuda de Conexão',
    icon: HelpCircle,
  },
];

const SECTION_TITLES: Record<NavSection, string> = {
  overview: 'Visão Geral do Servidor',
  files: 'Arquivos Compartilhados (Web)',
  shares: 'Compartilhamentos Samba',
  directories: 'Diretórios e Permissões POSIX',
  'samba-users': 'Usuários Samba e Matriz de Acesso',
  logs: 'Monitoramento de Logs em Tempo Real',
  rbac: 'Controle de Acesso, Perfis e Grupos',
  backup: 'Backup e Restauração',
  tls: 'Certificado HTTPS / TLS',
  'system-settings': 'Configurações do Sistema (mDNS e Portas)',
  help: 'Ajuda para Conectar aos Compartilhamentos',
};

export function AppShell({
  activeSection,
  onSelectSection,
  darkMode,
  onToggleTheme,
  children,
}: {
  activeSection: NavSection;
  onSelectSection: (section: NavSection) => void;
  darkMode: boolean;
  onToggleTheme: () => void;
  children: React.ReactNode;
}) {
  const { user, logout, hasPermission, changePassword, snoozeTwoFactorPrompt } = useAuth();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [pwdModalOpen, setPwdModalOpen] = useState(false);
  const [twoFactorModalOpen, setTwoFactorModalOpen] = useState(false);
  const [snoozingTwoFactor, setSnoozingTwoFactor] = useState(false);
  const [curPassword, setCurPassword] = useState('');
  const [nextPassword, setNextPassword] = useState('');
  const [confirmNextPassword, setConfirmNextPassword] = useState('');
  const [pwdBusy, setPwdBusy] = useState(false);
  const [pwdFeedback, setPwdFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  const mandatoryTwoFactor = Boolean(
    user && user.id !== 'env-super-admin' && user.twoFactorSetupRequired
  );

  const shouldShowTwoFactorBanner = Boolean(
    user &&
      !mandatoryTwoFactor &&
      user.id !== 'env-super-admin' &&
      !user.twoFactorEnabled &&
      (!user.twoFactorPromptSnoozedUntil ||
        Number.isNaN(Date.parse(user.twoFactorPromptSnoozedUntil)) ||
        Date.parse(user.twoFactorPromptSnoozedUntil) <= Date.now())
  );

  const handleSnoozeTwoFactor = async () => {
    if (snoozingTwoFactor) return;
    setSnoozingTwoFactor(true);
    try {
      await snoozeTwoFactorPrompt();
    } finally {
      setSnoozingTwoFactor(false);
    }
  };

  const isOperatorOrAdmin =
    hasPermission('shares:read') ||
    hasPermission('users:read') ||
    hasPermission('logs:read') ||
    hasPermission('rbac:manage') ||
    hasPermission('directories:browse');

  const visibleItems = NAV_ITEMS.filter((item) => {
    if (item.adminOnly && !isOperatorOrAdmin) return false;
    return !item.requiredPermission || hasPermission(item.requiredPermission);
  });

  const openPasswordModal = () => {
    setCurPassword('');
    setNextPassword('');
    setConfirmNextPassword('');
    setPwdFeedback(null);
    setPwdModalOpen(true);
    setMobileMenuOpen(false);
  };

  const handleSelfPasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwdFeedback(null);

    if (!isStrongPassword(nextPassword, user?.username)) {
      setPwdFeedback({
        kind: 'err',
        text: 'A nova senha não cumpre todos os requisitos de segurança.',
      });
      return;
    }

    if (nextPassword !== confirmNextPassword) {
      setPwdFeedback({
        kind: 'err',
        text: 'A confirmação da nova senha não coincide.',
      });
      return;
    }

    setPwdBusy(true);
    try {
      await changePassword(curPassword, nextPassword);
      setPwdFeedback({ kind: 'ok', text: 'Senha alterada com sucesso.' });
      setCurPassword('');
      setNextPassword('');
      setConfirmNextPassword('');
      window.setTimeout(() => {
        setPwdModalOpen(false);
        setPwdFeedback(null);
      }, 900);
    } catch (err) {
      setPwdFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Não foi possível alterar a senha.',
      });
    } finally {
      setPwdBusy(false);
    }
  };

  const passwordMetaLabel =
    user?.passwordMaxAgeDays === 0
      ? 'Senha sem expiração'
      : user?.passwordDaysRemaining !== null && user?.passwordDaysRemaining !== undefined
        ? `Senha expira em ${user.passwordDaysRemaining}d`
        : null;

  const renderNav = () => (
    <nav aria-label="Navegação principal" className="flex-1 px-3 py-4 space-y-1">
      {visibleItems.map((item) => {
        const Icon = item.icon;
        const active = activeSection === item.id;
        return (
          <button
            key={item.id}
            type="button"
            onClick={() => {
              onSelectSection(item.id);
              setMobileMenuOpen(false);
            }}
            className={`w-full flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors whitespace-nowrap ${
              active
                ? 'bg-sky-700 text-white'
                : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/80'
            }`}
          >
            <Icon className="h-4 w-4 shrink-0" />
            <span className="truncate">{item.label}</span>
          </button>
        );
      })}
    </nav>
  );

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex">
      {/* Desktop sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:fixed lg:inset-y-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="h-16 flex items-center gap-2.5 px-5 border-b border-slate-200 dark:border-slate-800">
          <div className="h-8 w-8 rounded-lg bg-sky-700 text-white flex items-center justify-center shrink-0">
            <Server className="h-4 w-4" />
          </div>
          <span className="text-base font-bold tracking-tight font-display text-slate-900 dark:text-white whitespace-nowrap">
            SambaGuard
          </span>
        </div>

        {renderNav()}

        <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
          <div className="text-xs">
            <div className="font-semibold text-slate-900 dark:text-white truncate">
              {user?.fullName}
            </div>
            <div className="text-slate-500 dark:text-slate-400 truncate mt-0.5">
              {user?.profileName}
            </div>
            {passwordMetaLabel && (
              <div
                className={`mt-1 text-[11px] tabular-nums ${
                  user?.passwordDaysRemaining !== null &&
                  user?.passwordDaysRemaining !== undefined &&
                  user.passwordDaysRemaining <= 5
                    ? 'text-amber-700 dark:text-amber-400 font-medium'
                    : 'text-slate-400 dark:text-slate-500'
                }`}
              >
                {passwordMetaLabel}
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => {
              setTwoFactorModalOpen(true);
              setMobileMenuOpen(false);
            }}
            className="w-full inline-flex items-center justify-between gap-2 rounded-lg border border-slate-200 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <span className="inline-flex items-center gap-1.5">
              <ShieldCheck
                className={`h-3.5 w-3.5 ${
                  user?.twoFactorEnabled
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              />
              Autenticação 2FA
            </span>
            <span
              className={`text-[10px] font-semibold px-1.5 py-0.5 rounded ${
                user?.twoFactorEnabled
                  ? 'bg-emerald-100 dark:bg-emerald-900/40 text-emerald-700 dark:text-emerald-300'
                  : mandatoryTwoFactor
                    ? 'bg-amber-100 dark:bg-amber-900/40 text-amber-800 dark:text-amber-300'
                    : 'bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400'
              }`}
            >
              {user?.twoFactorEnabled ? 'Ativo' : mandatoryTwoFactor ? 'Obrigatório' : 'Inativo'}
            </span>
          </button>

          <button
            type="button"
            onClick={openPasswordModal}
            className="w-full inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <KeyRound className="h-3.5 w-3.5" />
            Alterar minha senha
          </button>

          <div className="flex items-center justify-between gap-2">
            <button
              type="button"
              onClick={onToggleTheme}
              aria-label={darkMode ? 'Ativar tema claro' : 'Ativar tema escuro'}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              {darkMode ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
              {darkMode ? 'Claro' : 'Escuro'}
            </button>

            <button
              type="button"
              onClick={() => void logout()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sair
            </button>
          </div>
        </div>
      </aside>

      {/* Mobile drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/50"
            onClick={() => setMobileMenuOpen(false)}
          />
          <div className="relative z-10 w-64 max-w-[82vw] bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 flex flex-col">
            <div className="h-16 flex items-center justify-between px-5 border-b border-slate-200 dark:border-slate-800">
              <span className="text-base font-bold font-display text-slate-900 dark:text-white">
                SambaGuard
              </span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-1 text-slate-500"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            {renderNav()}
            <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
              <button
                type="button"
                onClick={() => {
                  setTwoFactorModalOpen(true);
                  setMobileMenuOpen(false);
                }}
                className="w-full inline-flex items-center justify-between gap-2 rounded-lg border border-slate-200 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                <span className="inline-flex items-center gap-1.5">
                  <ShieldCheck
                    className={`h-3.5 w-3.5 ${
                      user?.twoFactorEnabled
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : 'text-slate-500 dark:text-slate-400'
                    }`}
                  />
                  Autenticação 2FA
                </span>
                <span
                  className={`text-[10px] font-semibold px-1.5 py-0.5 rounded ${
                    user?.twoFactorEnabled
                      ? 'bg-emerald-100 dark:bg-emerald-900/40 text-emerald-700 dark:text-emerald-300'
                      : 'bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400'
                  }`}
                >
                  {user?.twoFactorEnabled ? 'Ativo' : 'Inativo'}
                </span>
              </button>
              <button
                type="button"
                onClick={openPasswordModal}
                className="w-full inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                <KeyRound className="h-3.5 w-3.5" />
                Alterar minha senha
              </button>
              <div className="flex items-center justify-between">
                <button
                  type="button"
                  onClick={onToggleTheme}
                  className="text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  {darkMode ? 'Tema Claro' : 'Tema Escuro'}
                </button>
                <button
                  type="button"
                  onClick={() => void logout()}
                  className="text-xs font-medium text-red-600 dark:text-red-400"
                >
                  Sair
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Main viewport */}
      <div className="flex-1 flex flex-col lg:pl-64 min-w-0">
        <header className="h-16 sticky top-0 z-30 flex items-center justify-between gap-6 px-6 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 backdrop-blur-xs">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Abrir menu"
              className="lg:hidden p-2 -ml-2 text-slate-600 dark:text-slate-300"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-400 hidden sm:inline whitespace-nowrap">SambaGuard</span>
              <span className="text-slate-300 dark:text-slate-700 hidden sm:inline">/</span>
              <h1 className="text-sm sm:text-base font-semibold text-slate-900 dark:text-white truncate">
                {SECTION_TITLES[activeSection]}
              </h1>
            </div>
          </div>

          <div className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0 hidden md:block">
            <span className="font-mono text-slate-700 dark:text-slate-300">{user?.username}</span>
            <span className="mx-2" aria-hidden="true">
              ·
            </span>
            <span>{user?.effectivePermissions.length} permissões ativas</span>
          </div>
        </header>

        <main className="flex-1 p-6 max-w-[1440px] w-full mx-auto">
          {shouldShowTwoFactorBanner && (
            <section
              aria-label="Recomendação de autenticação em dois fatores"
              className="mb-6 rounded-xl border border-sky-200 dark:border-sky-800/70 bg-sky-50/80 dark:bg-sky-950/30 px-5 py-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4"
            >
              <div className="flex items-start gap-3 min-w-0">
                <div className="h-9 w-9 rounded-lg bg-sky-100 dark:bg-sky-900/50 text-sky-700 dark:text-sky-400 flex items-center justify-center shrink-0 mt-0.5">
                  <ShieldCheck className="h-5 w-5" />
                </div>
                <div className="min-w-0">
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                    Proteja sua conta com autenticação em dois fatores (2FA)
                  </h2>
                  <p className="mt-1 text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                    A verificação em duas etapas solicita um código temporário de 6 dígitos do seu
                    aplicativo autenticador além da senha, mantendo seus arquivos e o painel
                    protegidos mesmo que sua senha vaze ou seja descoberta.
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                <button
                  type="button"
                  onClick={() => setTwoFactorModalOpen(true)}
                  className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-3.5 py-2 text-xs font-medium text-white transition-colors whitespace-nowrap"
                >
                  Configurar 2FA agora
                </button>
                <button
                  type="button"
                  disabled={snoozingTwoFactor}
                  onClick={() => void handleSnoozeTwoFactor()}
                  className="inline-flex items-center justify-center rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-60 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors whitespace-nowrap"
                >
                  {snoozingTwoFactor ? 'Salvando...' : 'Lembrar daqui 3 dias'}
                </button>
              </div>
            </section>
          )}
          {children}
        </main>
      </div>

      {(twoFactorModalOpen || mandatoryTwoFactor) && (
        <Suspense fallback={null}>
          <TwoFactorModal
            mandatory={mandatoryTwoFactor}
            onLogout={() => void logout()}
            onClose={() => {
              if (!mandatoryTwoFactor) setTwoFactorModalOpen(false);
            }}
          />
        </Suspense>
      )}

      {/* Self-service change password modal */}
      {pwdModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 overflow-y-auto"
        >
          <div className="w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl my-8">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                Alterar senha da conta
              </h3>
              <button
                type="button"
                onClick={() => setPwdModalOpen(false)}
                className="text-slate-400 hover:text-slate-600"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <form onSubmit={handleSelfPasswordChange} className="p-6 space-y-4">
              {pwdFeedback && (
                <div
                  className={`flex items-start gap-2 rounded-lg border px-3.5 py-2.5 text-xs ${
                    pwdFeedback.kind === 'ok'
                      ? 'border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300'
                      : 'border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 text-red-700 dark:text-red-300'
                  }`}
                >
                  {pwdFeedback.kind === 'ok' ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
                  ) : (
                    <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                  )}
                  <span>{pwdFeedback.text}</span>
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Senha atual
                </label>
                <input
                  type="password"
                  required
                  autoComplete="current-password"
                  value={curPassword}
                  onChange={(e) => setCurPassword(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Nova senha forte
                </label>
                <input
                  type="password"
                  required
                  minLength={8}
                  autoComplete="new-password"
                  value={nextPassword}
                  onChange={(e) => setNextPassword(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
                <PasswordStrengthChecklist password={nextPassword} username={user?.username} />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Confirmar nova senha
                </label>
                <input
                  type="password"
                  required
                  minLength={8}
                  autoComplete="new-password"
                  value={confirmNextPassword}
                  onChange={(e) => setConfirmNextPassword(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>

              <div className="flex justify-end gap-2.5 pt-2 border-t border-slate-200 dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => setPwdModalOpen(false)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  disabled={pwdBusy}
                  className="rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-sm font-medium text-white disabled:opacity-60"
                >
                  {pwdBusy ? 'Atualizando...' : 'Atualizar senha'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
