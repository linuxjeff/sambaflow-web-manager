import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import type { NextFunction, Request, Response } from 'express';
import {
  type AuthenticatedUser,
  DEFAULT_MAX_CONCURRENT_SESSIONS,
  DEFAULT_SESSION_IDLE_TIMEOUT_MINUTES,
  type EffectiveSessionPolicy,
  type GlobalSessionPolicy,
  MAX_MAX_CONCURRENT_SESSIONS,
  MAX_SESSION_IDLE_TIMEOUT_MINUTES,
  MIN_MAX_CONCURRENT_SESSIONS,
  MIN_SESSION_IDLE_TIMEOUT_MINUTES,
  type PermissionKey,
  SESSION_MAX_LIFETIME_HOURS,
  type SessionTerminationCode,
} from '../../shared/types.ts';
import { serverConfig } from '../config.ts';
import { stateStore } from '../db/store.ts';
import { resolveAuthenticatedUser, resolveEffectiveSessionPolicy } from './rbac.ts';

export interface SessionRecord {
  tokenId: string;
  userId: string;
  isEnvAdmin: boolean;
  createdAt: number;
  lastActivityAt: number;
  expiresAt: number;
}

export interface SessionTerminatedEvent {
  tokenId: string;
  userId: string;
  code: SessionTerminationCode;
  message: string;
}

export interface SessionPolicyUpdatedEvent {
  scope: 'global' | 'user';
  userId?: string;
}

interface TerminatedReasonRecord {
  code: SessionTerminationCode;
  message: string;
  at: number;
}

export type TokenAuthResult =
  | {
      ok: true;
      user: AuthenticatedUser;
      tokenId: string;
      session: SessionRecord;
    }
  | {
      ok: false;
      code: SessionTerminationCode;
      error: string;
    };

const SESSION_MAX_LIFETIME_MS = SESSION_MAX_LIFETIME_HOURS * 60 * 60 * 1000; // 12h
const ACTIVITY_THROTTLE_MS = 15_000; // 15s throttle for lastActivityAt updates
const SWEEP_INTERVAL_MS = 15_000; // 15s authoritative server sweep
const TERMINATED_REASON_TTL_MS = 30 * 60 * 1000; // 30m memory of termination reason for next 401
const MAX_TERMINATED_REASONS = 500;
const HARD_PER_USER_SAFETY_CAP = 100;
const MAX_TOTAL_SESSIONS = 1000;

export const sessionEvents = new EventEmitter();
sessionEvents.setMaxListeners(50);

const activeSessions = new Map<string, SessionRecord>();
const terminatedReasons = new Map<string, TerminatedReasonRecord>();
let sweepTimer: NodeJS.Timeout | null = null;
let flushTimer: NodeJS.Timeout | null = null;

function getSessionsFilePath(): string {
  return path.join(serverConfig.dataDir, 'sessions.json');
}

function persistSessionsNow(): void {
  if (flushTimer) {
    clearTimeout(flushTimer);
    flushTimer = null;
  }
  try {
    const filePath = getSessionsFilePath();
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o750 });
    const tmpPath = `${filePath}.${process.pid}.tmp`;
    const list = Array.from(activeSessions.values());
    fs.writeFileSync(tmpPath, JSON.stringify({ sessions: list }, null, 2), {
      encoding: 'utf-8',
      mode: 0o600,
    });
    fs.renameSync(tmpPath, filePath);
  } catch {
    // Non-fatal in read-only or ephemeral test environments
  }
}

function scheduleSessionsFlush(): void {
  if (flushTimer) return;
  flushTimer = setTimeout(() => {
    flushTimer = null;
    persistSessionsNow();
  }, 2_000);
  if (typeof flushTimer.unref === 'function') {
    flushTimer.unref();
  }
}

function loadPersistedSessions(): void {
  try {
    const filePath = getSessionsFilePath();
    if (!fs.existsSync(filePath)) return;
    const raw = fs.readFileSync(filePath, 'utf-8');
    const parsed = JSON.parse(raw) as { sessions?: unknown };
    if (!Array.isArray(parsed?.sessions)) return;
    const now = Date.now();
    for (const item of parsed.sessions) {
      if (
        item &&
        typeof item === 'object' &&
        typeof (item as SessionRecord).tokenId === 'string' &&
        typeof (item as SessionRecord).userId === 'string' &&
        typeof (item as SessionRecord).createdAt === 'number' &&
        typeof (item as SessionRecord).expiresAt === 'number' &&
        (item as SessionRecord).expiresAt > now
      ) {
        const rec = item as SessionRecord;
        activeSessions.set(rec.tokenId, {
          tokenId: rec.tokenId,
          userId: rec.userId,
          isEnvAdmin: Boolean(rec.isEnvAdmin),
          createdAt: rec.createdAt,
          lastActivityAt:
            typeof rec.lastActivityAt === 'number' && rec.lastActivityAt > 0
              ? rec.lastActivityAt
              : rec.createdAt,
          expiresAt: rec.expiresAt,
        });
      }
    }
  } catch {
    // Ignore corrupted session cache on boot
  }
}

loadPersistedSessions();

export function getTerminationMessage(code: SessionTerminationCode): string {
  switch (code) {
    case 'SESSION_IDLE_EXPIRED':
      return 'Sua sessão foi encerrada automaticamente por inatividade. Faça login novamente para continuar.';
    case 'SESSION_LIMIT_EXCEEDED':
      return 'Sua sessão foi encerrada porque o limite máximo de sessões simultâneas desta conta foi atingido em outro acesso.';
    case 'SESSION_EXPIRED':
      return 'Sua sessão atingiu a validade máxima permitida. Faça login novamente.';
    case 'SESSION_REVOKED':
    default:
      return 'Sessão inválida ou encerrada. Faça login novamente.';
  }
}

export function validateSessionIdleTimeout(raw: unknown, allowNull = false): number | null {
  if (raw === null) {
    if (allowNull) return null;
    throw new Error('Informe 0 (desativado) ou um valor inteiro entre 5 e 720 minutos.');
  }
  if (typeof raw !== 'number' || !Number.isInteger(raw)) {
    throw new Error('Tempo de inatividade inválido. Informe 0 (desativado) ou um número inteiro entre 5 e 720 minutos.');
  }
  if (raw === 0) return 0;
  if (raw < MIN_SESSION_IDLE_TIMEOUT_MINUTES || raw > MAX_SESSION_IDLE_TIMEOUT_MINUTES) {
    throw new Error(
      `Tempo de inatividade deve ser 0 (desativado) ou estar entre ${MIN_SESSION_IDLE_TIMEOUT_MINUTES} e ${MAX_SESSION_IDLE_TIMEOUT_MINUTES} minutos.`
    );
  }
  return raw;
}

export function validateMaxConcurrentSessions(raw: unknown, allowNull = false): number | null {
  if (raw === null) {
    if (allowNull) return null;
    throw new Error('Informe 0 (ilimitado) ou um número inteiro entre 1 e 20 sessões simultâneas.');
  }
  if (typeof raw !== 'number' || !Number.isInteger(raw)) {
    throw new Error('Limite de sessões simultâneas inválido. Informe 0 (ilimitado) ou um inteiro entre 1 e 20.');
  }
  if (raw === 0) return 0;
  if (raw < MIN_MAX_CONCURRENT_SESSIONS || raw > MAX_MAX_CONCURRENT_SESSIONS) {
    throw new Error(
      `Limite de sessões simultâneas deve ser 0 (ilimitado) ou estar entre ${MIN_MAX_CONCURRENT_SESSIONS} e ${MAX_MAX_CONCURRENT_SESSIONS}.`
    );
  }
  return raw;
}

export function getGlobalSessionPolicy(): GlobalSessionPolicy {
  const sp = stateStore.get().systemSettings.sessionPolicy;
  return {
    sessionIdleTimeoutMinutes:
      typeof sp?.sessionIdleTimeoutMinutes === 'number'
        ? sp.sessionIdleTimeoutMinutes
        : DEFAULT_SESSION_IDLE_TIMEOUT_MINUTES,
    maxConcurrentSessions:
      typeof sp?.maxConcurrentSessions === 'number'
        ? sp.maxConcurrentSessions
        : DEFAULT_MAX_CONCURRENT_SESSIONS,
    requireAdminTwoFactor: Boolean(sp?.requireAdminTwoFactor),
  };
}

export function getEffectiveSessionPolicyForUser(
  userId: string,
  isEnvAdmin = false
): EffectiveSessionPolicy {
  const state = stateStore.get();
  const globalPolicy = getGlobalSessionPolicy();
  if (isEnvAdmin) {
    return resolveEffectiveSessionPolicy({}, globalPolicy);
  }
  const user = state.panelUsers.find((u) => u.id === userId);
  return resolveEffectiveSessionPolicy(
    {
      sessionIdleTimeoutMinutes: user?.sessionIdleTimeoutMinutes ?? null,
      maxConcurrentSessions: user?.maxConcurrentSessions ?? null,
    },
    globalPolicy
  );
}

export function rebindSessionUser(tokenId: string | undefined, userId: string): void {
  if (!tokenId) return;
  const session = activeSessions.get(tokenId);
  if (!session) return;
  session.userId = userId;
  session.lastActivityAt = Date.now();
  persistSessionsNow();
}

function recordTerminationReason(tokenId: string, code: SessionTerminationCode): void {
  const now = Date.now();
  terminatedReasons.set(tokenId, {
    code,
    message: getTerminationMessage(code),
    at: now,
  });
  if (terminatedReasons.size > MAX_TERMINATED_REASONS) {
    for (const [id, rec] of terminatedReasons.entries()) {
      if (now - rec.at > TERMINATED_REASON_TTL_MS || terminatedReasons.size > MAX_TERMINATED_REASONS) {
        terminatedReasons.delete(id);
      }
      if (terminatedReasons.size <= MAX_TERMINATED_REASONS) break;
    }
  }
}

function terminateSessionInternal(
  session: SessionRecord,
  code: SessionTerminationCode,
  emitEvent = true
): void {
  activeSessions.delete(session.tokenId);
  recordTerminationReason(session.tokenId, code);
  if (emitEvent) {
    const evt: SessionTerminatedEvent = {
      tokenId: session.tokenId,
      userId: session.userId,
      code,
      message: getTerminationMessage(code),
    };
    sessionEvents.emit('terminated', evt);
  }
}

function isSessionIdleExpired(session: SessionRecord, now: number): boolean {
  const policy = getEffectiveSessionPolicyForUser(session.userId, session.isEnvAdmin);
  if (policy.idleTimeoutMinutes <= 0) return false;
  return now - session.lastActivityAt >= policy.idleTimeoutMinutes * 60_000;
}

export function sweepExpiredAndIdleSessions(now = Date.now()): number {
  let removed = 0;
  for (const session of Array.from(activeSessions.values())) {
    if (session.expiresAt <= now) {
      terminateSessionInternal(session, 'SESSION_EXPIRED', true);
      removed += 1;
    } else if (isSessionIdleExpired(session, now)) {
      terminateSessionInternal(session, 'SESSION_IDLE_EXPIRED', true);
      removed += 1;
    }
  }
  if (removed > 0) {
    persistSessionsNow();
  }
  return removed;
}

export function startSessionSweepScheduler(): void {
  if (sweepTimer) return;
  sweepExpiredAndIdleSessions();
  sweepTimer = setInterval(() => {
    sweepExpiredAndIdleSessions();
  }, SWEEP_INTERVAL_MS);
  if (typeof sweepTimer.unref === 'function') {
    sweepTimer.unref();
  }
}

export function stopSessionSweepScheduler(): void {
  if (sweepTimer) {
    clearInterval(sweepTimer);
    sweepTimer = null;
  }
  persistSessionsNow();
}

export function notifySessionPolicyUpdated(scope: 'global' | 'user', userId?: string): void {
  const evt: SessionPolicyUpdatedEvent = { scope, userId };
  sessionEvents.emit('policy-updated', evt);
}

function signToken(tokenId: string): string {
  const sig = crypto
    .createHmac('sha256', serverConfig.sessionSecret)
    .update(tokenId)
    .digest('base64url');
  return `${tokenId}.${sig}`;
}

export function verifyTokenFormat(rawToken: string): string | null {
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

export function enforceConcurrentSessionLimit(
  userId: string,
  keepTokenId?: string | null,
  isEnvAdmin = false
): number {
  const now = Date.now();
  sweepExpiredAndIdleSessions(now);

  const policy = getEffectiveSessionPolicyForUser(userId, isEnvAdmin);
  const effectiveCap =
    policy.maxConcurrentSessions === 0
      ? HARD_PER_USER_SAFETY_CAP
      : policy.maxConcurrentSessions;

  const userSessions: SessionRecord[] = [];
  for (const session of activeSessions.values()) {
    if (session.userId === userId) {
      userSessions.push(session);
    }
  }

  if (userSessions.length <= effectiveCap) {
    return 0;
  }

  // Sort newest first, while guaranteeing keepTokenId stays at index 0 if present
  userSessions.sort((a, b) => {
    if (keepTokenId && a.tokenId === keepTokenId) return -1;
    if (keepTokenId && b.tokenId === keepTokenId) return 1;
    return b.createdAt - a.createdAt;
  });

  const toEvict = userSessions.slice(effectiveCap);
  for (const oldSession of toEvict) {
    terminateSessionInternal(oldSession, 'SESSION_LIMIT_EXCEEDED', true);
  }
  if (toEvict.length > 0) {
    persistSessionsNow();
  }
  return toEvict.length;
}

export function enforceGlobalConcurrentSessionLimits(keepTokenId?: string | null): number {
  const now = Date.now();
  sweepExpiredAndIdleSessions(now);

  const usersSeen = new Map<string, boolean>();
  for (const session of activeSessions.values()) {
    if (!usersSeen.has(session.userId)) {
      usersSeen.set(session.userId, session.isEnvAdmin);
    }
  }

  let totalEvicted = 0;
  for (const [userId, isEnvAdmin] of usersSeen.entries()) {
    totalEvicted += enforceConcurrentSessionLimit(userId, keepTokenId, isEnvAdmin);
  }
  return totalEvicted;
}

export function createSession(userId: string, isEnvAdmin = false): string {
  const now = Date.now();
  sweepExpiredAndIdleSessions(now);

  // Enforce global defensive memory cap across all users
  if (activeSessions.size >= MAX_TOTAL_SESSIONS) {
    let oldest: SessionRecord | null = null;
    for (const s of activeSessions.values()) {
      if (!oldest || s.createdAt < oldest.createdAt) {
        oldest = s;
      }
    }
    if (oldest) {
      terminateSessionInternal(oldest, 'SESSION_LIMIT_EXCEEDED', true);
    }
  }

  const tokenId = crypto.randomBytes(24).toString('base64url');
  activeSessions.set(tokenId, {
    tokenId,
    userId,
    isEnvAdmin,
    createdAt: now,
    lastActivityAt: now,
    expiresAt: now + SESSION_MAX_LIFETIME_MS,
  });

  // Enforce effective per-user concurrent session limit while keeping the newly issued session
  enforceConcurrentSessionLimit(userId, tokenId, isEnvAdmin);
  persistSessionsNow();
  return signToken(tokenId);
}

export function revokeSession(rawToken: string): void {
  const tokenId = verifyTokenFormat(rawToken);
  if (!tokenId) return;
  const existing = activeSessions.get(tokenId);
  if (existing) {
    terminateSessionInternal(existing, 'SESSION_REVOKED', true);
    persistSessionsNow();
  }
}

export function revokeSessionsForUser(userId: string): void {
  let changed = false;
  for (const session of Array.from(activeSessions.values())) {
    if (session.userId === userId) {
      terminateSessionInternal(session, 'SESSION_REVOKED', true);
      changed = true;
    }
  }
  if (changed) {
    persistSessionsNow();
  }
}

export function revokeOtherSessionsForUser(userId: string, keepRawToken?: string): void {
  const keepTokenId = keepRawToken ? verifyTokenFormat(keepRawToken) : null;
  let changed = false;
  for (const session of Array.from(activeSessions.values())) {
    if (session.userId === userId && session.tokenId !== keepTokenId) {
      terminateSessionInternal(session, 'SESSION_REVOKED', true);
      changed = true;
    }
  }
  if (changed) {
    persistSessionsNow();
  }
}

export function getActiveSessionCount(): number {
  sweepExpiredAndIdleSessions();
  return activeSessions.size;
}

export function getActiveSessionCountForUser(userId: string): number {
  sweepExpiredAndIdleSessions();
  let count = 0;
  for (const session of activeSessions.values()) {
    if (session.userId === userId) count += 1;
  }
  return count;
}

export function touchSessionActivity(tokenId: string, force = false): void {
  const session = activeSessions.get(tokenId);
  if (!session) return;
  const now = Date.now();
  if (force || now - session.lastActivityAt >= ACTIVITY_THROTTLE_MS) {
    session.lastActivityAt = now;
    scheduleSessionsFlush();
  }
}

export function authenticateTokenDetailed(
  rawToken: string | undefined,
  options?: { touchActivity?: boolean }
): TokenAuthResult {
  if (!rawToken) {
    return {
      ok: false,
      code: 'SESSION_REVOKED',
      error: getTerminationMessage('SESSION_REVOKED'),
    };
  }

  const tokenId = verifyTokenFormat(rawToken);
  if (!tokenId) {
    return {
      ok: false,
      code: 'SESSION_REVOKED',
      error: getTerminationMessage('SESSION_REVOKED'),
    };
  }

  const session = activeSessions.get(tokenId);
  if (!session) {
    const remembered = terminatedReasons.get(tokenId);
    if (remembered && Date.now() - remembered.at <= TERMINATED_REASON_TTL_MS) {
      return {
        ok: false,
        code: remembered.code,
        error: remembered.message,
      };
    }
    return {
      ok: false,
      code: 'SESSION_REVOKED',
      error: getTerminationMessage('SESSION_REVOKED'),
    };
  }

  const now = Date.now();
  if (session.expiresAt <= now) {
    terminateSessionInternal(session, 'SESSION_EXPIRED', true);
    persistSessionsNow();
    return {
      ok: false,
      code: 'SESSION_EXPIRED',
      error: getTerminationMessage('SESSION_EXPIRED'),
    };
  }

  const state = stateStore.get();
  const globalPolicy = getGlobalSessionPolicy();

  let authUser: AuthenticatedUser;
  if (session.isEnvAdmin) {
    const superProfile = state.profiles.find((p) => p.id === 'profile-super-admin');
    const epoch = new Date(0).toISOString();
    const effectiveSessionPolicy = resolveEffectiveSessionPolicy({}, globalPolicy);
    authUser = {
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
      twoFactorSetupRequired: false,
      sessionIdleTimeoutMinutes: null,
      maxConcurrentSessions: null,
      effectiveSessionPolicy,
    };
  } else {
    const user = state.panelUsers.find((u) => u.id === session.userId);
    if (!user || !user.active) {
      terminateSessionInternal(session, 'SESSION_REVOKED', true);
      persistSessionsNow();
      return {
        ok: false,
        code: 'SESSION_REVOKED',
        error: getTerminationMessage('SESSION_REVOKED'),
      };
    }
    authUser = resolveAuthenticatedUser(user, state.profiles, state.groups, globalPolicy);
  }

  // Enforce effective per-user inactivity timeout authoritatively
  const idleLimitMinutes = authUser.effectiveSessionPolicy.idleTimeoutMinutes;
  if (idleLimitMinutes > 0 && now - session.lastActivityAt >= idleLimitMinutes * 60_000) {
    terminateSessionInternal(session, 'SESSION_IDLE_EXPIRED', true);
    persistSessionsNow();
    return {
      ok: false,
      code: 'SESSION_IDLE_EXPIRED',
      error: getTerminationMessage('SESSION_IDLE_EXPIRED'),
    };
  }

  if (options?.touchActivity !== false && now - session.lastActivityAt >= ACTIVITY_THROTTLE_MS) {
    session.lastActivityAt = now;
    scheduleSessionsFlush();
  }

  return {
    ok: true,
    user: authUser,
    tokenId,
    session,
  };
}

export function authenticateToken(
  rawToken: string | undefined,
  options?: { touchActivity?: boolean }
): AuthenticatedUser | null {
  const result = authenticateTokenDetailed(rawToken, options);
  return result.ok ? result.user : null;
}

export interface AuthedRequest extends Request {
  user?: AuthenticatedUser;
  authToken?: string;
  sessionTokenId?: string;
}

export function extractBearerToken(req: Request): string | undefined {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return undefined;
  return header.slice(7).trim();
}

function isBackgroundSyncRequest(req: Request): boolean {
  const val = req.get('x-background-sync');
  return val === '1' || val === 'true';
}

export function requireAuthAllowPasswordChange(
  req: AuthedRequest,
  res: Response,
  next: NextFunction
): void {
  const token = extractBearerToken(req);
  const auth = authenticateTokenDetailed(token, {
    touchActivity: !isBackgroundSyncRequest(req),
  });
  if (!auth.ok) {
    res.status(401).json({ error: auth.error, code: auth.code });
    return;
  }
  req.user = auth.user;
  req.authToken = token;
  req.sessionTokenId = auth.tokenId;
  next();
}

export function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req);
  const auth = authenticateTokenDetailed(token, {
    touchActivity: !isBackgroundSyncRequest(req),
  });
  if (!auth.ok) {
    res.status(401).json({ error: auth.error, code: auth.code });
    return;
  }
  if (auth.user.passwordChangeRequired) {
    res.status(403).json({
      error: auth.user.passwordExpired
        ? 'Sua senha expirou. Defina uma nova senha forte para continuar.'
        : 'Troca obrigatória de senha no primeiro acesso. Defina sua nova senha forte para continuar.',
      code: 'PASSWORD_CHANGE_REQUIRED',
    });
    return;
  }
  req.user = auth.user;
  req.authToken = token;
  req.sessionTokenId = auth.tokenId;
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
    if (req.user.twoFactorSetupRequired) {
      res.status(403).json({
        error:
          'A política de segurança exige autenticação em dois fatores (2FA) ativa para administradores. Configure o 2FA para continuar.',
        code: 'TWO_FACTOR_SETUP_REQUIRED',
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
