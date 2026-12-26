import {
  type AccessGroup,
  type AdminProfile,
  type AuthenticatedUser,
  DEFAULT_MAX_CONCURRENT_SESSIONS,
  DEFAULT_SESSION_IDLE_TIMEOUT_MINUTES,
  type EffectiveSessionPolicy,
  type GlobalSessionPolicy,
  type PermissionKey,
  PERMISSION_CATALOG,
} from '../../shared/types.ts';
import { stateStore, type StoredPanelUser } from '../db/store.ts';
import {
  computePasswordExpiration,
  DEFAULT_PASSWORD_MAX_AGE_DAYS,
} from './password.ts';

const VALID_PERMISSIONS = new Set<string>(PERMISSION_CATALOG.map((p) => p.key));

export function sanitizePermissions(input: unknown): PermissionKey[] {
  if (!Array.isArray(input)) return [];
  const unique = new Set<PermissionKey>();
  for (const item of input) {
    if (typeof item === 'string' && VALID_PERMISSIONS.has(item)) {
      unique.add(item as PermissionKey);
    }
  }
  return Array.from(unique);
}

export function resolveEffectiveSessionPolicy(
  userOverrides: {
    sessionIdleTimeoutMinutes?: number | null;
    maxConcurrentSessions?: number | null;
  },
  globalPolicy?: GlobalSessionPolicy
): EffectiveSessionPolicy {
  const globalIdle =
    typeof globalPolicy?.sessionIdleTimeoutMinutes === 'number'
      ? globalPolicy.sessionIdleTimeoutMinutes
      : DEFAULT_SESSION_IDLE_TIMEOUT_MINUTES;
  const globalMax =
    typeof globalPolicy?.maxConcurrentSessions === 'number'
      ? globalPolicy.maxConcurrentSessions
      : DEFAULT_MAX_CONCURRENT_SESSIONS;

  const hasCustomIdle =
    typeof userOverrides.sessionIdleTimeoutMinutes === 'number' &&
    Number.isInteger(userOverrides.sessionIdleTimeoutMinutes);
  const hasCustomMax =
    typeof userOverrides.maxConcurrentSessions === 'number' &&
    Number.isInteger(userOverrides.maxConcurrentSessions);

  return {
    idleTimeoutMinutes: hasCustomIdle ? userOverrides.sessionIdleTimeoutMinutes! : globalIdle,
    maxConcurrentSessions: hasCustomMax ? userOverrides.maxConcurrentSessions! : globalMax,
    idleTimeoutSource: hasCustomIdle ? 'custom' : 'global',
    maxConcurrentSessionsSource: hasCustomMax ? 'custom' : 'global',
  };
}

export function resolveAuthenticatedUser(
  user: StoredPanelUser,
  profiles: AdminProfile[],
  groups: AccessGroup[],
  globalSessionPolicy?: GlobalSessionPolicy
): AuthenticatedUser {
  const profile = profiles.find((p) => p.id === user.profileId);
  const assignedGroups = groups.filter((g) => user.groupIds.includes(g.id));

  const permSet = new Set<PermissionKey>();
  if (profile) {
    for (const p of profile.permissions) permSet.add(p);
  }
  for (const g of assignedGroups) {
    for (const p of g.permissions) permSet.add(p);
  }

  const {
    passwordHash: _omittedPasswordHash,
    twoFactorSecret: _omittedTotpSecret,
    twoFactorRecoveryCodeHashes: storedRecoveryHashes,
    twoFactorLastUsedStep: _omittedLastUsedStep,
    ...safeUser
  } = user;
  void _omittedPasswordHash;
  void _omittedTotpSecret;
  void _omittedLastUsedStep;

  const passwordMaxAgeDays =
    typeof safeUser.passwordMaxAgeDays === 'number'
      ? safeUser.passwordMaxAgeDays
      : DEFAULT_PASSWORD_MAX_AGE_DAYS;
  const passwordLastChangedAt = safeUser.passwordLastChangedAt || safeUser.createdAt;
  const mustChangePassword = Boolean(safeUser.mustChangePassword);
  const exp = computePasswordExpiration(passwordLastChangedAt, passwordMaxAgeDays);

  const twoFactorEnabled = Boolean(user.twoFactorEnabled && user.twoFactorSecret);
  const twoFactorEnabledAt = twoFactorEnabled ? user.twoFactorEnabledAt ?? null : null;
  const twoFactorRecoveryCodesRemaining = twoFactorEnabled && Array.isArray(storedRecoveryHashes)
    ? storedRecoveryHashes.length
    : 0;
  const twoFactorPromptSnoozedUntil =
    typeof user.twoFactorPromptSnoozedUntil === 'string' && user.twoFactorPromptSnoozedUntil
      ? user.twoFactorPromptSnoozedUntil
      : null;

  const sessionIdleTimeoutMinutes =
    typeof user.sessionIdleTimeoutMinutes === 'number' && Number.isInteger(user.sessionIdleTimeoutMinutes)
      ? user.sessionIdleTimeoutMinutes
      : null;
  const maxConcurrentSessions =
    typeof user.maxConcurrentSessions === 'number' && Number.isInteger(user.maxConcurrentSessions)
      ? user.maxConcurrentSessions
      : null;
  const resolvedGlobalPolicy = globalSessionPolicy ?? stateStore.get().systemSettings.sessionPolicy;
  const effectiveSessionPolicy = resolveEffectiveSessionPolicy(
    { sessionIdleTimeoutMinutes, maxConcurrentSessions },
    resolvedGlobalPolicy
  );
  const twoFactorSetupRequired = Boolean(
    resolvedGlobalPolicy?.requireAdminTwoFactor &&
      permSet.has('rbac:manage') &&
      !twoFactorEnabled
  );

  return {
    ...safeUser,
    mustChangePassword,
    passwordMaxAgeDays,
    passwordLastChangedAt,
    profileName: profile?.name ?? 'Perfil personalizado',
    groupNames: assignedGroups.map((g) => g.name),
    effectivePermissions: Array.from(permSet),
    ...exp,
    passwordChangeRequired: mustChangePassword || exp.passwordExpired,
    twoFactorEnabled,
    twoFactorEnabledAt,
    twoFactorRecoveryCodesRemaining,
    twoFactorPromptSnoozedUntil,
    twoFactorSetupRequired,
    sessionIdleTimeoutMinutes,
    maxConcurrentSessions,
    effectiveSessionPolicy,
  };
}
