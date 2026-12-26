import React, { Suspense, lazy, useMemo } from 'react';
import { Archive, Globe, Shield, ShieldCheck } from 'lucide-react';
import type { PermissionKey } from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';

export type SystemSettingsTab = 'network' | 'tls' | 'backup' | 'rbac';

const SystemSettingsView = lazy(() =>
  import('./SystemSettingsView').then((m) => ({ default: m.SystemSettingsView }))
);
const TlsCertificateView = lazy(() =>
  import('../tls/TlsCertificateView').then((m) => ({ default: m.TlsCertificateView }))
);
const BackupRestoreView = lazy(() =>
  import('../backup/BackupRestoreView').then((m) => ({ default: m.BackupRestoreView }))
);
const AccessControlView = lazy(() =>
  import('../rbac/AccessControlView').then((m) => ({ default: m.AccessControlView }))
);

interface SettingsTabDef {
  id: SystemSettingsTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  requiredPermission: PermissionKey;
}

const SETTINGS_TABS: SettingsTabDef[] = [
  {
    id: 'network',
    label: 'Rede e Portas',
    icon: Globe,
    requiredPermission: 'service:control',
  },
  {
    id: 'tls',
    label: 'Certificado HTTPS',
    icon: ShieldCheck,
    requiredPermission: 'service:control',
  },
  {
    id: 'backup',
    label: 'Backup e Restauração',
    icon: Archive,
    requiredPermission: 'rbac:manage',
  },
  {
    id: 'rbac',
    label: 'Acesso e Perfis RBAC',
    icon: Shield,
    requiredPermission: 'rbac:manage',
  },
];

export function SystemSettingsHubView({
  activeTab,
  onSelectTab,
  onOpenHelp,
}: {
  activeTab: SystemSettingsTab;
  onSelectTab: (tab: SystemSettingsTab) => void;
  onOpenHelp?: () => void;
}) {
  const { hasPermission } = useAuth();

  const availableTabs = useMemo(
    () => SETTINGS_TABS.filter((tab) => hasPermission(tab.requiredPermission)),
    [hasPermission]
  );

  if (availableTabs.length === 0) {
    return null;
  }

  const effectiveTab: SystemSettingsTab = availableTabs.some((t) => t.id === activeTab)
    ? activeTab
    : availableTabs[0].id;

  return (
    <div className="space-y-6">
      <div
        role="tablist"
        aria-label="Seções de Configurações do Sistema"
        className="flex items-center gap-1 overflow-x-auto border-b border-slate-200 dark:border-slate-800 -mx-1 px-1"
      >
        {availableTabs.map((tab) => {
          const Icon = tab.icon;
          const active = effectiveTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => onSelectTab(tab.id)}
              className={`relative inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium whitespace-nowrap transition-colors border-b-2 -mb-px ${
                active
                  ? 'border-sky-700 dark:border-sky-400 text-sky-700 dark:text-sky-400'
                  : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200 hover:border-slate-300 dark:hover:border-slate-700'
              }`}
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      <Suspense
        fallback={
          <div className="py-16 flex items-center justify-center text-sm text-slate-500">
            Carregando módulo...
          </div>
        }
      >
        {effectiveTab === 'network' && hasPermission('service:control') && (
          <SystemSettingsView
            onOpenHelp={onOpenHelp}
            onOpenTls={() => onSelectTab('tls')}
          />
        )}
        {effectiveTab === 'tls' && hasPermission('service:control') && (
          <TlsCertificateView onOpenSettings={() => onSelectTab('network')} />
        )}
        {effectiveTab === 'backup' && hasPermission('rbac:manage') && <BackupRestoreView />}
        {effectiveTab === 'rbac' && hasPermission('rbac:manage') && <AccessControlView />}
      </Suspense>
    </div>
  );
}
