import React, { useEffect, useState } from 'react';
import { AuthProvider, useAuth } from './client/context/AuthContext';
import { LoginView } from './client/components/auth/LoginView';
import { ForcePasswordChangeView } from './client/components/auth/ForcePasswordChangeView';
import { AppShell } from './client/components/layout/AppShell';
import { OverviewView, type NavSection } from './client/components/dashboard/OverviewView';
import { WebFilesView } from './client/components/files/WebFilesView';
import { SharesView } from './client/components/shares/SharesView';
import { DirectoriesView } from './client/components/directories/DirectoriesView';
import { SambaUsersView } from './client/components/users/SambaUsersView';
import { LogsView } from './client/components/logs/LogsView';
import { AccessControlView } from './client/components/rbac/AccessControlView';
import { SystemSettingsView } from './client/components/settings/SystemSettingsView';
import { TlsCertificateView } from './client/components/tls/TlsCertificateView';
import { ConnectionHelpView } from './client/components/help/ConnectionHelpView';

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
      setPrefillSharePath(null);
      setOpenFileShareId(null);
      return;
    }
    setPrefillSharePath(null);
    setOpenFileShareId(null);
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
      case 'rbac':
        return hasPermission('rbac:manage');
      case 'tls':
      case 'system-settings':
        return hasPermission('service:control');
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
      {effectiveSection === 'overview' && isOperatorOrAdmin && (
        <OverviewView onNavigate={setSection} />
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
      {effectiveSection === 'rbac' && hasPermission('rbac:manage') && <AccessControlView />}
      {effectiveSection === 'tls' && hasPermission('service:control') && (
        <TlsCertificateView onOpenSettings={() => setSection('system-settings')} />
      )}
      {effectiveSection === 'system-settings' && hasPermission('service:control') && (
        <SystemSettingsView
          onOpenHelp={() => setSection('help')}
          onOpenTls={() => setSection('tls')}
        />
      )}
      {effectiveSection === 'help' && (
        <ConnectionHelpView
          onOpenWebFiles={hasPermission('files:access') ? handleOpenShareFiles : undefined}
        />
      )}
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
