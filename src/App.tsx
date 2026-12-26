import React, { Suspense, lazy, useEffect, useState } from 'react';
import { AuthProvider, useAuth } from './client/context/AuthContext';
import { LoginView } from './client/components/auth/LoginView';
import { ForcePasswordChangeView } from './client/components/auth/ForcePasswordChangeView';
import { AppShell } from './client/components/layout/AppShell';
import type { NavSection } from './client/components/dashboard/OverviewView';
import type { SystemSettingsTab } from './client/components/settings/SystemSettingsHubView';

const OverviewView = lazy(() =>
  import('./client/components/dashboard/OverviewView').then((m) => ({ default: m.OverviewView }))
);
const WebFilesView = lazy(() =>
  import('./client/components/files/WebFilesView').then((m) => ({ default: m.WebFilesView }))
);
const SharesView = lazy(() =>
  import('./client/components/shares/SharesView').then((m) => ({ default: m.SharesView }))
);
const DirectoriesView = lazy(() =>
  import('./client/components/directories/DirectoriesView').then((m) => ({
    default: m.DirectoriesView,
  }))
);
const SambaUsersView = lazy(() =>
  import('./client/components/users/SambaUsersView').then((m) => ({ default: m.SambaUsersView }))
);
const LogsView = lazy(() =>
  import('./client/components/logs/LogsView').then((m) => ({ default: m.LogsView }))
);
const SystemSettingsHubView = lazy(() =>
  import('./client/components/settings/SystemSettingsHubView').then((m) => ({
    default: m.SystemSettingsHubView,
  }))
);
const ConnectionHelpView = lazy(() =>
  import('./client/components/help/ConnectionHelpView').then((m) => ({
    default: m.ConnectionHelpView,
  }))
);

const THEME_STORAGE_KEY = 'sambaguard_theme';

function readInitialDarkMode(): boolean {
  try {
    return window.localStorage.getItem(THEME_STORAGE_KEY) === 'dark';
  } catch {
    return false;
  }
}

function WorkspaceApp() {
  const { user, loading, hasPermission } = useAuth();
  const [section, setSection] = useState<NavSection>('overview');
  const [settingsTab, setSettingsTab] = useState<SystemSettingsTab>('network');
  const [prefillSharePath, setPrefillSharePath] = useState<string | null>(null);
  const [openFileShareId, setOpenFileShareId] = useState<string | null>(null);
  const [darkMode, setDarkMode] = useState<boolean>(readInitialDarkMode);

  const isOperatorOrAdmin =
    hasPermission('shares:read') ||
    hasPermission('users:read') ||
    hasPermission('logs:read') ||
    hasPermission('rbac:manage') ||
    hasPermission('directories:browse');

  const toggleTheme = () => setDarkMode((prev) => !prev);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, darkMode ? 'dark' : 'light');
    } catch {
      // Ignore storage restrictions
    }
  }, [darkMode]);

  useEffect(() => {
    if (!user) {
      setSection('overview');
      setSettingsTab('network');
      setPrefillSharePath(null);
      setOpenFileShareId(null);
      return;
    }
    setPrefillSharePath(null);
    setOpenFileShareId(null);
    setSettingsTab('network');
    setSection(isOperatorOrAdmin ? 'overview' : hasPermission('files:access') ? 'files' : 'help');
  }, [user?.id, isOperatorOrAdmin]);

  if (loading) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex items-center justify-center text-sm text-slate-500">
        Carregando SambaGuard...
      </div>
    );
  }

  if (!user) {
    return <LoginView darkMode={darkMode} onToggleTheme={toggleTheme} />;
  }

  if (user.passwordChangeRequired) {
    return <ForcePasswordChangeView darkMode={darkMode} onToggleTheme={toggleTheme} />;
  }

  const handleShareDirectory = (fullPath: string) => {
    setPrefillSharePath(fullPath);
    setSection('shares');
  };

  const handleOpenShareFiles = (shareId?: string) => {
    setOpenFileShareId(shareId ?? null);
    setSection('files');
  };

  const handleNavigate = (target: NavSection, tab?: SystemSettingsTab) => {
    if (tab) {
      setSettingsTab(tab);
    }
    setSection(target);
  };

  const canAccessSystemSettings = hasPermission('service:control') || hasPermission('rbac:manage');

  const canAccessSection = (target: NavSection): boolean => {
    switch (target) {
      case 'overview':
        return isOperatorOrAdmin;
      case 'files':
        return hasPermission('files:access');
      case 'shares':
        return hasPermission('shares:read');
      case 'directories':
        return hasPermission('directories:browse');
      case 'samba-users':
        return hasPermission('users:read');
      case 'logs':
        return hasPermission('logs:read');
      case 'system-settings':
        return canAccessSystemSettings;
      case 'help':
        return true;
      default:
        return false;
    }
  };

  const fallbackSection: NavSection = isOperatorOrAdmin
    ? 'overview'
    : hasPermission('files:access')
      ? 'files'
      : 'help';

  const effectiveSection: NavSection = canAccessSection(section) ? section : fallbackSection;

  return (
    <AppShell
      activeSection={effectiveSection}
      onSelectSection={setSection}
      darkMode={darkMode}
      onToggleTheme={toggleTheme}
    >
      <Suspense
        fallback={
          <div className="py-16 flex items-center justify-center text-sm text-slate-500">
            Carregando módulo...
          </div>
        }
      >
        {effectiveSection === 'overview' && isOperatorOrAdmin && (
          <OverviewView onNavigate={handleNavigate} />
        )}
        {effectiveSection === 'files' && hasPermission('files:access') && (
          <WebFilesView initialShareId={openFileShareId} />
        )}
        {effectiveSection === 'shares' && hasPermission('shares:read') && (
          <SharesView
            prefillPath={prefillSharePath}
            onClearPrefill={() => setPrefillSharePath(null)}
            onOpenShareFiles={hasPermission('files:access') ? handleOpenShareFiles : undefined}
          />
        )}
        {effectiveSection === 'directories' && hasPermission('directories:browse') && (
          <DirectoriesView onShareDirectory={handleShareDirectory} />
        )}
        {effectiveSection === 'samba-users' && hasPermission('users:read') && <SambaUsersView />}
        {effectiveSection === 'logs' && hasPermission('logs:read') && <LogsView />}
        {effectiveSection === 'system-settings' && canAccessSystemSettings && (
          <SystemSettingsHubView
            activeTab={settingsTab}
            onSelectTab={setSettingsTab}
            onOpenHelp={() => setSection('help')}
          />
        )}
        {effectiveSection === 'help' && (
          <ConnectionHelpView
            onOpenWebFiles={hasPermission('files:access') ? handleOpenShareFiles : undefined}
          />
        )}
      </Suspense>
    </AppShell>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <WorkspaceApp />
    </AuthProvider>
  );
}
