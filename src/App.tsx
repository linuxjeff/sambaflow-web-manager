import React, { useEffect, useState } from 'react';
import { AuthProvider, useAuth } from './client/context/AuthContext';
import { LoginView } from './client/components/auth/LoginView';
import { ForcePasswordChangeView } from './client/components/auth/ForcePasswordChangeView';
import { AppShell } from './client/components/layout/AppShell';
import { OverviewView, type NavSection } from './client/components/dashboard/OverviewView';
import { SharesView } from './client/components/shares/SharesView';
import { DirectoriesView } from './client/components/directories/DirectoriesView';
import { SambaUsersView } from './client/components/users/SambaUsersView';
import { LogsView } from './client/components/logs/LogsView';
import { AccessControlView } from './client/components/rbac/AccessControlView';
import { PackagingView } from './client/components/packaging/PackagingView';

function WorkspaceApp() {
  const { user, loading, hasPermission } = useAuth();
  const [section, setSection] = useState<NavSection>('overview');
  const [prefillSharePath, setPrefillSharePath] = useState<string | null>(null);
  const [darkMode, setDarkMode] = useState(false);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
  }, [darkMode]);

  if (loading) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex items-center justify-center text-sm text-slate-500">
        Carregando SambaGuard...
      </div>
    );
  }

  if (!user) {
    return <LoginView />;
  }

  if (user.passwordChangeRequired) {
    return <ForcePasswordChangeView />;
  }

  const handleShareDirectory = (fullPath: string) => {
    setPrefillSharePath(fullPath);
    setSection('shares');
  };

  return (
    <AppShell
      activeSection={section}
      onSelectSection={setSection}
      darkMode={darkMode}
      onToggleTheme={() => setDarkMode((prev) => !prev)}
    >
      {section === 'overview' && <OverviewView onNavigate={setSection} />}
      {section === 'shares' && hasPermission('shares:read') && (
        <SharesView
          prefillPath={prefillSharePath}
          onClearPrefill={() => setPrefillSharePath(null)}
        />
      )}
      {section === 'directories' && hasPermission('directories:browse') && (
        <DirectoriesView onShareDirectory={handleShareDirectory} />
      )}
      {section === 'samba-users' && hasPermission('users:read') && <SambaUsersView />}
      {section === 'logs' && hasPermission('logs:read') && <LogsView />}
      {section === 'rbac' && hasPermission('rbac:manage') && <AccessControlView />}
      {section === 'packaging' && <PackagingView />}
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
