import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import type {
  AuthenticatedUser,
  PermissionKey,
  TwoFactorLoginChallenge,
} from '../../shared/types';
import { apiRequest } from '../services/api';

interface AuthStatus {
  requiresInitialSetup: boolean;
  hasEnvAdmin: boolean;
  mode: 'system' | 'sandbox';
}

export type LoginResult = { requiresTwoFactor: false } | TwoFactorLoginChallenge;

interface AuthContextValue {
  token: string | null;
  user: AuthenticatedUser | null;
  status: AuthStatus | null;
  loading: boolean;
  login: (username: string, password: string) => Promise<LoginResult>;
  verifyTwoFactorLogin: (
    challengeToken: string,
    code: string,
    useRecoveryCode?: boolean
  ) => Promise<{ usedRecoveryCode: boolean; recoveryCodesRemaining: number }>;
  setupInitialAdmin: (payload: {
    username: string;
    fullName: string;
    email: string;
    password: string;
  }) => Promise<void>;
  changePassword: (currentPassword: string, newPassword: string) => Promise<void>;
  snoozeTwoFactorPrompt: () => Promise<void>;
  updateAuthSession: (nextUser: AuthenticatedUser, nextToken?: string) => void;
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
    } catch {
      // Avoid unhandled promise rejection during brief backend restarts
      setStatus((prev) =>
        prev ?? { requiresInitialSetup: false, hasEnvAdmin: false, mode: 'system' }
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchAuthStatus();
  }, [fetchAuthStatus]);

  const login = useCallback(async (username: string, password: string): Promise<LoginResult> => {
    const res = await apiRequest<
      | { token: string; user: AuthenticatedUser; requiresTwoFactor?: false }
      | TwoFactorLoginChallenge
    >('/api/auth/login', {
      method: 'POST',
      body: { username, password },
    });

    if ('requiresTwoFactor' in res && res.requiresTwoFactor) {
      return res;
    }

    setToken(res.token);
    setUser(res.user);
    setStatus((prev) => (prev ? { ...prev, requiresInitialSetup: false } : prev));
    return { requiresTwoFactor: false };
  }, []);

  const verifyTwoFactorLogin = useCallback(
    async (challengeToken: string, code: string, useRecoveryCode = false) => {
      const res = await apiRequest<{
        token: string;
        user: AuthenticatedUser;
        usedRecoveryCode?: boolean;
        recoveryCodesRemaining?: number;
      }>('/api/auth/login/2fa', {
        method: 'POST',
        body: { challengeToken, code, useRecoveryCode },
      });
      setToken(res.token);
      setUser(res.user);
      setStatus((prev) => (prev ? { ...prev, requiresInitialSetup: false } : prev));
      return {
        usedRecoveryCode: Boolean(res.usedRecoveryCode),
        recoveryCodesRemaining: res.recoveryCodesRemaining ?? res.user.twoFactorRecoveryCodesRemaining,
      };
    },
    []
  );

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

  const snoozeTwoFactorPrompt = useCallback(async () => {
    if (!token) throw new Error('Sessão não encontrada.');
    const res = await apiRequest<{
      ok: boolean;
      twoFactorPromptSnoozedUntil: string;
      user: AuthenticatedUser;
    }>('/api/auth/2fa/snooze', {
      method: 'POST',
      token,
    });
    setUser(res.user);
  }, [token]);

  const updateAuthSession = useCallback((nextUser: AuthenticatedUser, nextToken?: string) => {
    if (nextToken) {
      setToken(nextToken);
    }
    setUser(nextUser);
  }, []);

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
        verifyTwoFactorLogin,
        setupInitialAdmin,
        changePassword,
        snoozeTwoFactorPrompt,
        updateAuthSession,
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
