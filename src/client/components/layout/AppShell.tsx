import React, { useState } from 'react';
import {
  Activity,
  FolderOpen,
  HardDrive,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Package,
  Server,
  Shield,
  Sun,
  Users,
  X,
} from 'lucide-react';
import type { PermissionKey } from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import type { NavSection } from '../dashboard/OverviewView';

interface NavItem {
  id: NavSection;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  requiredPermission?: PermissionKey;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Visão Geral', icon: LayoutDashboard },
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
  { id: 'packaging', label: 'Pacote .deb e Linux', icon: Package },
];

const SECTION_TITLES: Record<NavSection, string> = {
  overview: 'Visão Geral do Servidor',
  shares: 'Compartilhamentos Samba',
  directories: 'Diretórios e Permissões POSIX',
  'samba-users': 'Usuários Samba e Matriz de Acesso',
  logs: 'Monitoramento de Logs em Tempo Real',
  rbac: 'Controle de Acesso, Perfis e Grupos',
  packaging: 'Empacotamento Debian 13 / Ubuntu 26.04',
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
  const { user, logout, hasPermission } = useAuth();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const visibleItems = NAV_ITEMS.filter(
    (item) => !item.requiredPermission || hasPermission(item.requiredPermission)
  );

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
          </div>

          <div className="flex items-center justify-between gap-2 pt-1">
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
            <div className="p-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between">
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

        <main className="flex-1 p-6 max-w-[1440px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
