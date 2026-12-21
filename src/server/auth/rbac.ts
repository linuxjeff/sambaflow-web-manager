import type {
  AccessGroup,
  AdminProfile,
  AuthenticatedUser,
  PermissionKey,
} from '../../shared/types.ts';
import type { StoredPanelUser } from '../db/store.ts';
import { PERMISSION_CATALOG } from '../../shared/types.ts';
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

export function resolveAuthenticatedUser(
  user: StoredPanelUser,
  profiles: AdminProfile[],
  groups: AccessGroup[]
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
  };
}
