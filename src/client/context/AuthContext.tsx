import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import type {
  AuthenticatedUser,
  PermissionKey,
  SessionTerminationCode,
  TwoFactorLoginChallenge,
} from '../../shared/types';
import {
  apiRequest,
  subscribeSessionTermination,
  type SessionTerminationNotice,
} from '../services/api';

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
  sessionNotice: SessionTerminationNotice | null;
  clearSessionNotice: () => void;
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
  refreshUser: (options?: { backgroundSync?: boolean }) => Promise<void>;
  hasPermission: (perm: PermissionKey) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

const MOUSE_MOVE_THROTTLE_MS = 1_000;
const IDLE_CHECK_INTERVAL_MS = 5_000;
const ACTIVITY_PING_INTERVAL_MS = 60_000;
const POLICY_FALLBACK_SYNC_INTERVAL_MS = 45_000;

export function AuthProvider({ children }: { children: React.ReactNode }) {
  // Token kept strictly in React memory (never persisted to localStorage)
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<AuthenticatedUser | null>(null);
  const [status, setStatus] = useState<AuthStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [sessionNotice, setSessionNotice] = useState<SessionTerminationNotice | null>(null);

  const tokenRef = useRef<string | null>(null);
  tokenRef.current = token;
  const idleTimeoutMinutesRef = useRef<number>(0);
  idleTimeoutMinutesRef.current = user?.effectiveSessionPolicy?.idleTimeoutMinutes ?? 0;

  const lastActivityAtRef = useRef<number>(Date.now());
  const lastPingAtRef = useRef<number>(Date.now());
  const lastMouseEventAtRef = useRef<number>(0);
  const terminatingRef = useRef<boolean>(false);

  const clearSessionNotice = useCallback(() => {
    setSessionNotice(null);
  }, []);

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

  const forceEndSession = useCallback(
    (notice: SessionTerminationNotice, notifyServerLogout = false) => {
      if (terminatingRef.current) return;
      const currentToken = tokenRef.current;
      if (!currentToken) return;

      terminatingRef.current = true;
      setToken(null);
      setUser(null);
      setSessionNotice(notice);

      if (notifyServerLogout) {
        void fetch('/api/auth/logout', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${currentToken}`,
            'X-Background-Sync': '1',
          },
        }).catch(() => {
          // Best-effort server logout
        });
      }

      void fetchAuthStatus().finally(() => {
        terminatingRef.current = false;
      });
    },
    [fetchAuthStatus]
  );

  // Listen to 401 session termination responses from any authenticated API call
  useEffect(() => {
    return subscribeSessionTermination((notice) => {
      if (!tokenRef.current) return;
      forceEndSession(notice, false);
    });
  }, [forceEndSession]);

  const establishAuthenticatedSession = useCallback((nextToken: string, nextUser: AuthenticatedUser) => {
    const now = Date.now();
    lastActivityAtRef.current = now;
    lastPingAtRef.current = now;
    terminatingRef.current = false;
    setSessionNotice(null);
    setToken(nextToken);
    setUser(nextUser);
    setStatus((prev) => (prev ? { ...prev, requiresInitialSetup: false } : prev));
  }, []);

  const login = useCallback(
    async (username: string, password: string): Promise<LoginResult> => {
      const res = await apiRequest<
        | { token: string; user: AuthenticatedUser; requiresTwoFactor?: false }
        | TwoFactorLoginChallenge
      >('/api/auth/login', {
        method: 'POST',
        body: { username, password },
      });

      if ('requiresTwoFactor' in res && res.requiresTwoFactor) {
        setSessionNotice(null);
        return res;
      }

      establishAuthenticatedSession(res.token, res.user);
      return { requiresTwoFactor: false };
    },
    [establishAuthenticatedSession]
  );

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
      establishAuthenticatedSession(res.token, res.user);
      return {
        usedRecoveryCode: Boolean(res.usedRecoveryCode),
        recoveryCodesRemaining:
          res.recoveryCodesRemaining ?? res.user.twoFactorRecoveryCodesRemaining,
      };
    },
    [establishAuthenticatedSession]
  );

  const setupInitialAdmin = useCallback(
    async (payload: { username: string; fullName: string; email: string; password: string }) => {
      const res = await apiRequest<{ token: string; user: AuthenticatedUser }>('/api/auth/setup', {
        method: 'POST',
        body: payload,
      });
      establishAuthenticatedSession(res.token, res.user);
    },
    [establishAuthenticatedSession]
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
      establishAuthenticatedSession(res.token, res.user);
    },
    [token, establishAuthenticatedSession]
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
    const currentToken = tokenRef.current;
    setToken(null);
    setUser(null);
    setSessionNotice(null);
    if (currentToken) {
      try {
        await apiRequest('/api/auth/logout', { method: 'POST', token: currentToken });
      } catch {
        // Ignore network errors on logout
      }
    }
    await fetchAuthStatus();
  }, [fetchAuthStatus]);

  const refreshUser = useCallback(async (options?: { backgroundSync?: boolean }) => {
    const currentToken = tokenRef.current;
    if (!currentToken) return;
    const res = await apiRequest<{ user: AuthenticatedUser }>('/api/auth/me', {
      token: currentToken,
      backgroundSync: options?.backgroundSync,
    });
    setUser(res.user);
  }, []);

  // Client inactivity monitor + throttled real activity tracking + 60s conditional ping
  useEffect(() => {
    if (!token) return;

    const recordActivity = () => {
      lastActivityAtRef.current = Date.now();
    };

    const handleMouseMove = () => {
      const now = Date.now();
      if (now - lastMouseEventAtRef.current >= MOUSE_MOVE_THROTTLE_MS) {
        lastMouseEventAtRef.current = now;
        lastActivityAtRef.current = now;
      }
    };

    const immediateEvents: Array<keyof WindowEventMap> = [
      'keydown',
      'pointerdown',
      'touchstart',
      'wheel',
      'scroll',
    ];
    for (const ev of immediateEvents) {
      window.addEventListener(ev, recordActivity, { passive: true });
    }
    window.addEventListener('mousemove', handleMouseMove, { passive: true });

    const idleCheckTimer = window.setInterval(() => {
      const limitMinutes = idleTimeoutMinutesRef.current;
      if (limitMinutes <= 0) return;
      const idleMs = Date.now() - lastActivityAtRef.current;
      if (idleMs >= limitMinutes * 60_000) {
        forceEndSession(
          {
            code: 'SESSION_IDLE_EXPIRED',
            message: `Sua sessão foi encerrada automaticamente após ${limitMinutes} minutos de inatividade.`,
          },
          true
        );
      }
    }, IDLE_CHECK_INTERVAL_MS);

    const pingTimer = window.setInterval(() => {
      const currentToken = tokenRef.current;
      if (!currentToken) return;
      // Only send /api/auth/ping when there was real local interaction since the last ping
      if (lastActivityAtRef.current <= lastPingAtRef.current) return;
      lastPingAtRef.current = Date.now();
      void apiRequest<{ ok: boolean }>('/api/auth/ping', {
        method: 'POST',
        token: currentToken,
      }).catch(() => {
        // 401 is handled globally by subscribeSessionTermination
      });
    }, ACTIVITY_PING_INTERVAL_MS);

    return () => {
      for (const ev of immediateEvents) {
        window.removeEventListener(ev, recordActivity);
      }
      window.removeEventListener('mousemove', handleMouseMove);
      window.clearInterval(idleCheckTimer);
      window.clearInterval(pingTimer);
    };
  }, [token, forceEndSession]);

  // Real-time WebSocket session channel (/ws/session) + background policy sync (never resets idle clock)
  useEffect(() => {
    if (!token) return;

    let closed = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let heartbeatTimer: number | null = null;

    const syncPolicyInBackground = () => {
      const currentToken = tokenRef.current;
      if (!currentToken || closed) return;
      void apiRequest<{ user: AuthenticatedUser }>('/api/auth/me', {
        token: currentToken,
        backgroundSync: true,
      })
        .then((res) => {
          if (!closed && tokenRef.current === currentToken) {
            // Update effectiveSessionPolicy immediately WITHOUT resetting lastActivityAtRef
            setUser(res.user);
          }
        })
        .catch(() => {
          // 401 is handled globally by subscribeSessionTermination
        });
    };

    const connect = () => {
      if (closed || !tokenRef.current) return;
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsUrl = `${protocol}//${window.location.host}/ws/session`;
      try {
        ws = new WebSocket(wsUrl);
      } catch {
        return;
      }

      ws.onopen = () => {
        ws?.send(JSON.stringify({ type: 'auth', token: tokenRef.current }));
        heartbeatTimer = window.setInterval(() => {
          if (ws?.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'ping' }));
          }
        }, 25_000);
      };

      ws.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data) as {
            type?: string;
            code?: SessionTerminationCode;
            message?: string;
          };
          if (payload.type === 'session_terminated') {
            forceEndSession(
              {
                code: payload.code || 'SESSION_REVOKED',
                message:
                  payload.message || 'Sua sessão foi encerrada. Faça login novamente para continuar.',
              },
              false
            );
          } else if (payload.type === 'session_policy_updated') {
            syncPolicyInBackground();
          }
        } catch {
          // Ignore invalid JSON frames
        }
      };

      ws.onclose = (ev) => {
        if (heartbeatTimer) window.clearInterval(heartbeatTimer);
        if (closed || !tokenRef.current) return;
        if (ev.code === 4001 || ev.code === 4003) {
          return;
        }
        reconnectTimer = window.setTimeout(connect, 2500);
      };

      ws.onerror = () => {
        ws?.close();
      };
    };

    connect();

    // Lightweight background sync fallback (X-Background-Sync: 1, never renews lastActivityAt)
    const fallbackSyncTimer = window.setInterval(
      syncPolicyInBackground,
      POLICY_FALLBACK_SYNC_INTERVAL_MS
    );

    return () => {
      closed = true;
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      if (heartbeatTimer) window.clearInterval(heartbeatTimer);
      window.clearInterval(fallbackSyncTimer);
      ws?.close();
    };
  }, [token, forceEndSession]);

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
        sessionNotice,
        clearSessionNotice,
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
