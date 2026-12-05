import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import type { AuthenticatedUser, PermissionKey } from '../../shared/types';
import { apiRequest } from '../services/api';

interface AuthStatus {
  requiresInitialSetup: boolean;
  hasEnvAdmin: boolean;
  mode: 'system' | 'sandbox';
}

interface AuthContextValue {
  token: string | null;
  user: AuthenticatedUser | null;
  status: AuthStatus | null;
  loading: boolean;
  login: (username: string, password: string) => Promise<void>;
  setupInitialAdmin: (payload: {
    username: string;
    fullName: string;
    email: string;
    password: string;
  }) => Promise<void>;
  changePassword: (currentPassword: string, newPassword: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshUser: () => Promise<void>;
  hasPermission: (perm: PermissionKey) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  // Token kept strictly in React memory (never persisted to localStorage)
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<AuthenticatedUser | null>(null);
  const [status, setStatus] = useState<AuthStatus | null>(null);
  const [loading, setLoading] = useState(true);

  const fetchAuthStatus = useCallback(async () => {
    try {
      const res = await apiRequest<AuthStatus>('/api/auth/status');
      setStatus(res);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchAuthStatus();
  }, [fetchAuthStatus]);

  const login = useCallback(async (username: string, password: string) => {
    const res = await apiRequest<{ token: string; user: AuthenticatedUser }>('/api/auth/login', {
      method: 'POST',
      body: { username, password },
    });
    setToken(res.token);
    setUser(res.user);
    setStatus((prev) => (prev ? { ...prev, requiresInitialSetup: false } : prev));
  }, []);

  const setupInitialAdmin = useCallback(
    async (payload: { username: string; fullName: string; email: string; password: string }) => {
      const res = await apiRequest<{ token: string; user: AuthenticatedUser }>('/api/auth/setup', {
        method: 'POST',
        body: payload,
      });
      setToken(res.token);
      setUser(res.user);
      setStatus((prev) => (prev ? { ...prev, requiresInitialSetup: false } : prev));
    },
    []
  );

  const changePassword = useCallback(
    async (currentPassword: string, newPassword: string) => {
      if (!token) throw new Error('Sessão não encontrada.');
      const res = await apiRequest<{ ok: boolean; token: string; user: AuthenticatedUser }>(
        '/api/auth/change-password',
        {
          method: 'POST',
          token,
          body: { currentPassword, newPassword },
        }
      );
      setToken(res.token);
      setUser(res.user);
    },
    [token]
  );

  const logout = useCallback(async () => {
    if (token) {
      try {
        await apiRequest('/api/auth/logout', { method: 'POST', token });
      } catch {
        // Ignore network errors on logout
      }
    }
    setToken(null);
    setUser(null);
    await fetchAuthStatus();
  }, [token, fetchAuthStatus]);

  const refreshUser = useCallback(async () => {
    if (!token) return;
    const res = await apiRequest<{ user: AuthenticatedUser }>('/api/auth/me', { token });
    setUser(res.user);
  }, [token]);

  const hasPermission = useCallback(
    (perm: PermissionKey) => {
      if (!user) return false;
      return user.effectivePermissions.includes(perm);
    },
    [user]
  );

  return (
    <AuthContext.Provider
      value={{
        token,
        user,
        status,
        loading,
        login,
        setupInitialAdmin,
        changePassword,
        logout,
        refreshUser,
        hasPermission,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
