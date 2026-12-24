import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import type { AuthenticatedUser, PermissionKey } from '../../shared/types.ts';
import { serverConfig } from '../config.ts';
import { stateStore } from '../db/store.ts';
import { resolveAuthenticatedUser } from './rbac.ts';

interface SessionRecord {
  tokenId: string;
  userId: string;
  isEnvAdmin: boolean;
  createdAt: number;
  expiresAt: number;
}

const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const MAX_SESSIONS_PER_USER = 10;
const MAX_TOTAL_SESSIONS = 1000;
const activeSessions = new Map<string, SessionRecord>();

function pruneExpiredSessions(now = Date.now()): void {
  for (const [id, session] of activeSessions.entries()) {
    if (session.expiresAt <= now) {
      activeSessions.delete(id);
    }
  }
}

function signToken(tokenId: string): string {
  const sig = crypto
    .createHmac('sha256', serverConfig.sessionSecret)
    .update(tokenId)
    .digest('base64url');
  return `${tokenId}.${sig}`;
}

function verifyTokenFormat(rawToken: string): string | null {
  const dotIdx = rawToken.indexOf('.');
  if (dotIdx <= 0) return null;
  const tokenId = rawToken.slice(0, dotIdx);
  const providedSig = rawToken.slice(dotIdx + 1);
  if (!tokenId || !providedSig) return null;

  const expectedSig = crypto
    .createHmac('sha256', serverConfig.sessionSecret)
    .update(tokenId)
    .digest('base64url');

  const a = Buffer.from(providedSig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  return tokenId;
}

export function createSession(userId: string, isEnvAdmin = false): string {
  const now = Date.now();
  pruneExpiredSessions(now);

  // Enforce per-user concurrent session cap (evict oldest first)
  const userSessions: SessionRecord[] = [];
  for (const session of activeSessions.values()) {
    if (session.userId === userId) {
      userSessions.push(session);
    }
  }
  if (userSessions.length >= MAX_SESSIONS_PER_USER) {
    userSessions.sort((a, b) => a.createdAt - b.createdAt);
    const excess = userSessions.length - MAX_SESSIONS_PER_USER + 1;
    for (let i = 0; i < excess; i += 1) {
      activeSessions.delete(userSessions[i].tokenId);
    }
  }

  // Enforce global session cap
  if (activeSessions.size >= MAX_TOTAL_SESSIONS) {
    let oldestId: string | null = null;
    let oldestCreated = Infinity;
    for (const [id, s] of activeSessions.entries()) {
      if (s.createdAt < oldestCreated) {
        oldestCreated = s.createdAt;
        oldestId = id;
      }
    }
    if (oldestId) {
      activeSessions.delete(oldestId);
    }
  }

  const tokenId = crypto.randomBytes(24).toString('base64url');
  activeSessions.set(tokenId, {
    tokenId,
    userId,
    isEnvAdmin,
    createdAt: now,
    expiresAt: now + SESSION_TTL_MS,
  });
  return signToken(tokenId);
}

export function revokeSession(rawToken: string): void {
  const tokenId = verifyTokenFormat(rawToken);
  if (tokenId) {
    activeSessions.delete(tokenId);
  }
}

export function revokeSessionsForUser(userId: string): void {
  for (const [id, session] of activeSessions.entries()) {
    if (session.userId === userId) {
      activeSessions.delete(id);
    }
  }
}

export function revokeOtherSessionsForUser(userId: string, keepRawToken?: string): void {
  const keepTokenId = keepRawToken ? verifyTokenFormat(keepRawToken) : null;
  for (const [id, session] of activeSessions.entries()) {
    if (session.userId === userId && id !== keepTokenId) {
      activeSessions.delete(id);
    }
  }
}

export function getActiveSessionCount(): number {
  const now = Date.now();
  let count = 0;
  for (const [id, session] of activeSessions.entries()) {
    if (session.expiresAt <= now) {
      activeSessions.delete(id);
    } else {
      count += 1;
    }
  }
  return count;
}

export function authenticateToken(rawToken: string | undefined): AuthenticatedUser | null {
  if (!rawToken) return null;
  const tokenId = verifyTokenFormat(rawToken);
  if (!tokenId) return null;

  const session = activeSessions.get(tokenId);
  if (!session) return null;
  if (session.expiresAt <= Date.now()) {
    activeSessions.delete(tokenId);
    return null;
  }

  const state = stateStore.get();
  if (session.isEnvAdmin) {
    const superProfile = state.profiles.find((p) => p.id === 'profile-super-admin');
    const epoch = new Date(0).toISOString();
    return {
      id: 'env-super-admin',
      username: serverConfig.adminUsernameEnv,
      fullName: 'Administrador de Sistema (ENV)',
      email: 'root@localhost',
      profileId: 'profile-super-admin',
      groupIds: ['group-infra-linux'],
      active: true,
      mustChangePassword: false,
      passwordMaxAgeDays: 0,
      passwordLastChangedAt: epoch,
      createdAt: epoch,
      lastLoginAt: new Date().toISOString(),
      profileName: superProfile?.name ?? 'Super Administrador',
      groupNames: ['Infraestrutura Linux'],
      effectivePermissions: superProfile?.permissions ?? [],
      passwordExpiresAt: null,
      passwordExpired: false,
      passwordDaysRemaining: null,
      passwordChangeRequired: false,
      twoFactorEnabled: false,
      twoFactorEnabledAt: null,
      twoFactorRecoveryCodesRemaining: 0,
      twoFactorPromptSnoozedUntil: null,
    };
  }

  const user = state.panelUsers.find((u) => u.id === session.userId);
  if (!user || !user.active) {
    activeSessions.delete(tokenId);
    return null;
  }

  return resolveAuthenticatedUser(user, state.profiles, state.groups);
}

export interface AuthedRequest extends Request {
  user?: AuthenticatedUser;
  authToken?: string;
}

export function extractBearerToken(req: Request): string | undefined {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return undefined;
  return header.slice(7).trim();
}

export function requireAuthAllowPasswordChange(
  req: AuthedRequest,
  res: Response,
  next: NextFunction
): void {
  const token = extractBearerToken(req);
  const user = authenticateToken(token);
  if (!user) {
    res.status(401).json({ error: 'Sessão inválida ou expirada. Faça login novamente.' });
    return;
  }
  req.user = user;
  req.authToken = token;
  next();
}

export function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req);
  const user = authenticateToken(token);
  if (!user) {
    res.status(401).json({ error: 'Sessão inválida ou expirada. Faça login novamente.' });
    return;
  }
  if (user.passwordChangeRequired) {
    res.status(403).json({
      error: user.passwordExpired
        ? 'Sua senha expirou. Defina uma nova senha forte para continuar.'
        : 'Troca obrigatória de senha no primeiro acesso. Defina sua nova senha forte para continuar.',
      code: 'PASSWORD_CHANGE_REQUIRED',
    });
    return;
  }
  req.user = user;
  req.authToken = token;
  next();
}

export function requirePermission(permission: PermissionKey) {
  return (req: AuthedRequest, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Autenticação obrigatória.' });
      return;
    }
    if (req.user.passwordChangeRequired) {
      res.status(403).json({
        error: 'Troca obrigatória de senha pendente.',
        code: 'PASSWORD_CHANGE_REQUIRED',
      });
      return;
    }
    if (!req.user.effectivePermissions.includes(permission)) {
      res.status(403).json({
        error: `Permissão insuficiente (${permission}). Solicite ajuste no seu perfil ou grupo administrativo.`,
      });
      return;
    }
    next();
  };
}
