import crypto from 'node:crypto';
import { Router } from 'express';
import { PERMISSION_CATALOG } from '../../shared/types.ts';
import {
  DEFAULT_PASSWORD_MAX_AGE_DAYS,
  hashPassword,
  sanitizePasswordMaxAgeDays,
  validatePasswordStrength,
} from '../auth/password.ts';
import { requireReauth } from '../auth/reauth.ts';
import { resolveAuthenticatedUser, sanitizePermissions } from '../auth/rbac.ts';
import {
  type AuthedRequest,
  enforceConcurrentSessionLimit,
  enforceGlobalConcurrentSessionLimits,
  getGlobalSessionPolicy,
  notifySessionPolicyUpdated,
  requireAuth,
  requirePermission,
  revokeSessionsForUser,
  sweepExpiredAndIdleSessions,
  validateMaxConcurrentSessions,
  validateSessionIdleTimeout,
} from '../auth/session.ts';
import { checkSlidingRateLimit, clearTwoFactorTransientStateForUser } from '../auth/totp.ts';
import { stateStore } from '../db/store.ts';
import { logEngine } from '../samba/logWatcher.ts';
import { syncOsSambaPassword } from '../samba/osProvisioner.ts';

export const rbacRouter = Router();

rbacRouter.use(requireAuth);

const USERNAME_RE = /^[a-zA-Z0-9._-]{3,32}$/;

function formatIdlePolicyLabel(val: number | null): string {
  if (val === null) return 'padrão global';
  if (val === 0) return 'desativado';
  return `${val} min`;
}

function formatConcurrentPolicyLabel(val: number | null): string {
  if (val === null) return 'padrão global';
  if (val === 0) return 'ilimitado';
  return `${val}x`;
}

rbacRouter.get('/overview', requirePermission('rbac:manage'), (_req, res) => {
  const state = stateStore.get();
  const sessionPolicy = getGlobalSessionPolicy();
  const users = state.panelUsers.map((u) =>
    resolveAuthenticatedUser(u, state.profiles, state.groups, sessionPolicy)
  );
  const customSessionUsersCount = users.filter(
    (u) => u.sessionIdleTimeoutMinutes !== null || u.maxConcurrentSessions !== null
  ).length;
  res.json({
    catalog: PERMISSION_CATALOG,
    profiles: state.profiles,
    groups: state.groups,
    users,
    sessionPolicy,
    customSessionUsersCount,
  });
});

// --- Global & Individual Session Policies ---

rbacRouter.get('/session-policy', requirePermission('rbac:manage'), (_req, res) => {
  const state = stateStore.get();
  const sessionPolicy = getGlobalSessionPolicy();
  const customSessionUsersCount = state.panelUsers.filter(
    (u) =>
      (typeof u.sessionIdleTimeoutMinutes === 'number' && Number.isInteger(u.sessionIdleTimeoutMinutes)) ||
      (typeof u.maxConcurrentSessions === 'number' && Number.isInteger(u.maxConcurrentSessions))
  ).length;
  res.json({ sessionPolicy, customSessionUsersCount });
});

rbacRouter.put('/session-policy', requirePermission('rbac:manage'), (req: AuthedRequest, res) => {
  const rate = checkSlidingRateLimit(
    `rbac:session-policy:${req.user?.id ?? req.ip ?? 'unknown'}`,
    20,
    5 * 60 * 1000
  );
  if (!rate.allowed) {
    res.setHeader('Retry-After', String(rate.retryAfterSeconds));
    res.status(429).json({
      error: `Muitas alterações de política em sequência. Aguarde ${rate.retryAfterSeconds}s e tente novamente.`,
      code: 'RATE_LIMITED',
    });
    return;
  }

  if (!requireReauth(req, res, 'alterar política global de sessão e segurança')) return;

  const before = getGlobalSessionPolicy();
  let nextIdle: number;
  let nextMax: number;
  try {
    nextIdle = validateSessionIdleTimeout(req.body?.sessionIdleTimeoutMinutes, false) as number;
    nextMax = validateMaxConcurrentSessions(req.body?.maxConcurrentSessions, false) as number;
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Parâmetros de política de sessão inválidos.',
    });
    return;
  }

  let nextRequireAdmin2fa = before.requireAdminTwoFactor;
  if (req.body?.requireAdminTwoFactor !== undefined) {
    if (typeof req.body.requireAdminTwoFactor !== 'boolean') {
      res.status(400).json({
        error: 'O parâmetro de 2FA obrigatório para administradores deve ser booleano (true/false).',
      });
      return;
    }
    nextRequireAdmin2fa = req.body.requireAdminTwoFactor;
  }

  // Prevent locking out the active DB administrator when turning on mandatory admin 2FA
  if (
    nextRequireAdmin2fa &&
    req.user?.id !== 'env-super-admin' &&
    !req.user?.twoFactorEnabled
  ) {
    res.status(400).json({
      error:
        'Ative o 2FA na sua própria conta antes de habilitar o 2FA obrigatório para administradores.',
      code: 'ADMIN_2FA_SELF_LOCKOUT',
    });
    return;
  }

  stateStore.update((draft) => {
    draft.systemSettings.sessionPolicy = {
      sessionIdleTimeoutMinutes: nextIdle,
      maxConcurrentSessions: nextMax,
      requireAdminTwoFactor: nextRequireAdmin2fa,
    };
    draft.systemSettings.updatedAt = new Date().toISOString();
  });

  // Immediately enforce tighter concurrent limits (preserving the admin's active session) and idle expiry
  const evictedSessionsCount = enforceGlobalConcurrentSessionLimits(req.sessionTokenId);
  const idleExpiredCount = sweepExpiredAndIdleSessions();
  notifySessionPolicyUpdated('global');

  const after = getGlobalSessionPolicy();
  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: req.user?.username,
    clientIp: req.ip,
    action: 'rbac.session_policy_updated',
    message: `Política global alterada: inatividade (${formatIdlePolicyLabel(before.sessionIdleTimeoutMinutes)} → ${formatIdlePolicyLabel(after.sessionIdleTimeoutMinutes)}), sessões simultâneas (${formatConcurrentPolicyLabel(before.maxConcurrentSessions)} → ${formatConcurrentPolicyLabel(after.maxConcurrentSessions)}), 2FA obrigatório p/ admins (${before.requireAdminTwoFactor ? 'ativado' : 'desativado'} → ${after.requireAdminTwoFactor ? 'ativado' : 'desativado'}).${evictedSessionsCount > 0 ? ` ${evictedSessionsCount} sessão(ões) excedente(s) encerrada(s).` : ''}${idleExpiredCount > 0 ? ` ${idleExpiredCount} sessão(ões) inativa(s) encerrada(s).` : ''}`,
  });

  res.json({
    sessionPolicy: after,
    evictedSessionsCount,
    idleExpiredCount,
  });
});

// --- Administrative Profiles ---

rbacRouter.post('/profiles', requirePermission('rbac:manage'), (req: AuthedRequest, res) => {
  const name = String(req.body?.name || '').trim();
  const description = String(req.body?.description || '').trim();
  const permissions = sanitizePermissions(req.body?.permissions);

  if (name.length < 3 || name.length > 60) {
    res.status(400).json({ error: 'Nome do perfil deve ter entre 3 e 60 caracteres.' });
    return;
  }
  if (permissions.length === 0) {
    res.status(400).json({ error: 'Selecione ao menos uma permissão para o perfil.' });
    return;
  }

  const state = stateStore.get();
  if (state.profiles.some((p) => p.name.toLowerCase() === name.toLowerCase())) {
    res.status(409).json({ error: 'Já existe um perfil administrativo com este nome.' });
    return;
  }

  const created = {
    id: `profile-${crypto.randomUUID().slice(0, 8)}`,
    name,
    description: description || 'Perfil administrativo personalizado.',
    permissions,
    isSystem: false,
    createdAt: new Date().toISOString(),
  };

  stateStore.update((draft) => {
    draft.profiles.push(created);
  });

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: req.user?.username,
    action: 'rbac.profile_created',
    message: `Perfil administrativo "${created.name}" criado com ${permissions.length} permissões.`,
  });

  res.status(201).json({ profile: created });
});

rbacRouter.put('/profiles/:id', requirePermission('rbac:manage'), (req: AuthedRequest, res) => {
  const { id } = req.params;
  const state = stateStore.get();
  const existing = state.profiles.find((p) => p.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Perfil administrativo não encontrado.' });
    return;
  }
  if (existing.id === 'profile-super-admin') {
    res.status(400).json({ error: 'O perfil Super Administrador não pode ter permissões reduzidas.' });
    return;
  }

  const name = String(req.body?.name || existing.name).trim();
  const description = String(req.body?.description ?? existing.description).trim();
  const permissions = sanitizePermissions(req.body?.permissions);

  if (name.length < 3 || permissions.length === 0) {
    res.status(400).json({ error: 'Informe nome válido e ao menos uma permissão.' });
    return;
  }

  stateStore.update((draft) => {
    const target = draft.profiles.find((p) => p.id === id);
    if (target) {
      target.name = name;
      target.description = description;
      target.permissions = permissions;
    }
  });

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: req.user?.username,
    action: 'rbac.profile_updated',
    message: `Perfil administrativo "${name}" atualizado (${permissions.length} permissões).`,
  });

  const updated = stateStore.get().profiles.find((p) => p.id === id);
  res.json({ profile: updated });
});

rbacRouter.delete('/profiles/:id', requirePermission('rbac:manage'), (req: AuthedRequest, res) => {
  const { id } = req.params;
  const state = stateStore.get();
  const existing = state.profiles.find((p) => p.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Perfil não encontrado.' });
    return;
  }
  if (existing.isSystem) {
    res.status(400).json({ error: 'Perfis padrão do sistema não podem ser removidos.' });
    return;
  }
  if (state.panelUsers.some((u) => u.profileId === id)) {
    res.status(409).json({
      error: 'Existem usuários vinculados a este perfil. Reatribua-os antes de excluir.',
    });
    return;
  }

  stateStore.update((draft) => {
    draft.profiles = draft.profiles.filter((p) => p.id !== id);
  });

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: req.user?.username,
    action: 'rbac.profile_deleted',
    message: `Perfil administrativo "${existing.name}" removido.`,
  });

  res.json({ ok: true });
});

// --- Permission Groups ---

rbacRouter.post('/groups', requirePermission('rbac:manage'), (req: AuthedRequest, res) => {
  const name = String(req.body?.name || '').trim();
  const description = String(req.body?.description || '').trim();
  const permissions = sanitizePermissions(req.body?.permissions);

  if (name.length < 3 || name.length > 60) {
    res.status(400).json({ error: 'Nome do grupo deve ter entre 3 e 60 caracteres.' });
    return;
  }
  if (permissions.length === 0) {
    res.status(400).json({ error: 'Selecione ao menos uma permissão para o grupo.' });
    return;
  }

  const state = stateStore.get();
  if (state.groups.some((g) => g.name.toLowerCase() === name.toLowerCase())) {
    res.status(409).json({ error: 'Já existe um grupo de permissão com este nome.' });
    return;
  }

  const created = {
    id: `group-${crypto.randomUUID().slice(0, 8)}`,
    name,
    description: description || 'Grupo de permissão personalizado.',
    permissions,
    createdAt: new Date().toISOString(),
  };

  stateStore.update((draft) => {
    draft.groups.push(created);
  });

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: req.user?.username,
    action: 'rbac.group_created',
    message: `Grupo de permissão "${created.name}" criado com ${permissions.length} permissões.`,
  });

  res.status(201).json({ group: created });
});

rbacRouter.put('/groups/:id', requirePermission('rbac:manage'), (req: AuthedRequest, res) => {
  const { id } = req.params;
  const state = stateStore.get();
  const existing = state.groups.find((g) => g.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Grupo de permissão não encontrado.' });
    return;
  }

  const name = String(req.body?.name || existing.name).trim();
  const description = String(req.body?.description ?? existing.description).trim();
  const permissions = sanitizePermissions(req.body?.permissions);

  if (name.length < 3 || permissions.length === 0) {
    res.status(400).json({ error: 'Informe nome válido e ao menos uma permissão.' });
    return;
  }

  stateStore.update((draft) => {
    const target = draft.groups.find((g) => g.id === id);
    if (target) {
      target.name = name;
      target.description = description;
      target.permissions = permissions;
    }
  });

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: req.user?.username,
    action: 'rbac.group_updated',
    message: `Grupo de permissão "${name}" atualizado (${permissions.length} permissões).`,
  });

  res.json({ group: stateStore.get().groups.find((g) => g.id === id) });
});

rbacRouter.delete('/groups/:id', requirePermission('rbac:manage'), (req: AuthedRequest, res) => {
  const { id } = req.params;
  const state = stateStore.get();
  const existing = state.groups.find((g) => g.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Grupo não encontrado.' });
    return;
  }

  stateStore.update((draft) => {
    draft.groups = draft.groups.filter((g) => g.id !== id);
    for (const user of draft.panelUsers) {
      user.groupIds = user.groupIds.filter((gid) => gid !== id);
    }
  });

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: req.user?.username,
    action: 'rbac.group_deleted',
    message: `Grupo de permissão "${existing.name}" excluído.`,
  });

  res.json({ ok: true });
});

// --- Panel Users ---

rbacRouter.post('/users', requirePermission('rbac:manage'), (req: AuthedRequest, res) => {
  const username = String(req.body?.username || '').trim().toLowerCase();
  const fullName = String(req.body?.fullName || '').trim();
  const email = String(req.body?.email || '').trim();
  const password = String(req.body?.password || '');
  const profileId = String(req.body?.profileId || '');
  const groupIds: string[] = Array.isArray(req.body?.groupIds)
    ? req.body.groupIds.map(String)
    : [];

  if (!USERNAME_RE.test(username)) {
    res.status(400).json({
      error: 'Nome de usuário inválido (3–32 caracteres: letras, números, ".", "_" ou "-").',
    });
    return;
  }
  if (!fullName) {
    res.status(400).json({ error: 'Informe o nome completo do operador.' });
    return;
  }

  const pwdErr = validatePasswordStrength(password, username);
  if (pwdErr) {
    res.status(400).json({ error: pwdErr });
    return;
  }

  let passwordMaxAgeDays = DEFAULT_PASSWORD_MAX_AGE_DAYS;
  try {
    passwordMaxAgeDays = sanitizePasswordMaxAgeDays(
      req.body?.passwordMaxAgeDays,
      DEFAULT_PASSWORD_MAX_AGE_DAYS
    );
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Vida útil de senha inválida.' });
    return;
  }

  // Padrão obrigatório: exigir troca de senha no primeiro acesso (exceto se o admin desmarcar explicitamente)
  const mustChangePassword = req.body?.mustChangePassword !== false;

  const state = stateStore.get();
  if (state.panelUsers.some((u) => u.username.toLowerCase() === username)) {
    res.status(409).json({ error: `O usuário "${username}" já existe no painel.` });
    return;
  }
  if (!state.profiles.some((p) => p.id === profileId)) {
    res.status(400).json({ error: 'Perfil administrativo selecionado é inválido.' });
    return;
  }

  const validGroupIds = groupIds.filter((gid) => state.groups.some((g) => g.id === gid));
  const id = `u-${crypto.randomUUID().slice(0, 8)}`;
  const passwordHash = hashPassword(password);
  const now = new Date().toISOString();

  stateStore.update((draft) => {
    draft.panelUsers.push({
      id,
      username,
      fullName,
      email: email || `${username}@localhost`,
      profileId,
      groupIds: validGroupIds,
      active: true,
      mustChangePassword,
      passwordMaxAgeDays,
      passwordLastChangedAt: now,
      createdAt: now,
      lastLoginAt: null,
      passwordHash,
    });
  });

  const next = stateStore.get();
  const created = next.panelUsers.find((u) => u.id === id)!;
  const safeUser = resolveAuthenticatedUser(created, next.profiles, next.groups);

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: req.user?.username,
    action: 'rbac.user_created',
    message: `Operador "${safeUser.username}" criado (perfil: ${safeUser.profileName}, validade senha: ${passwordMaxAgeDays > 0 ? `${passwordMaxAgeDays}d` : 'sem expiração'}, troca 1º acesso: ${mustChangePassword ? 'sim' : 'não'}).`,
  });

  res.status(201).json({ user: safeUser });
});

rbacRouter.put('/users/:id', requirePermission('rbac:manage'), async (req: AuthedRequest, res) => {
  const { id } = req.params;
  const state = stateStore.get();
  const existing = state.panelUsers.find((u) => u.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Usuário do painel não encontrado.' });
    return;
  }

  const fullName = String(req.body?.fullName ?? existing.fullName).trim();
  const email = String(req.body?.email ?? existing.email).trim();
  const profileId = String(req.body?.profileId ?? existing.profileId);
  const active = typeof req.body?.active === 'boolean' ? req.body.active : existing.active;
  const groupIds: string[] = Array.isArray(req.body?.groupIds)
    ? req.body.groupIds.map(String).filter((gid: string) => state.groups.some((g) => g.id === gid))
    : existing.groupIds;
  const newPassword = typeof req.body?.password === 'string' ? req.body.password : '';

  let passwordMaxAgeDays = existing.passwordMaxAgeDays ?? DEFAULT_PASSWORD_MAX_AGE_DAYS;
  try {
    passwordMaxAgeDays = sanitizePasswordMaxAgeDays(
      req.body?.passwordMaxAgeDays,
      passwordMaxAgeDays
    );
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Vida útil de senha inválida.' });
    return;
  }

  if (!state.profiles.some((p) => p.id === profileId)) {
    res.status(400).json({ error: 'Perfil administrativo inválido.' });
    return;
  }

  // Prevent locking out the last active Super Administrator
  const activeSuperAdmins = state.panelUsers.filter(
    (u) => u.active && u.profileId === 'profile-super-admin' && u.id !== id
  );
  if (
    existing.profileId === 'profile-super-admin' &&
    (!active || profileId !== 'profile-super-admin') &&
    activeSuperAdmins.length === 0
  ) {
    res.status(400).json({
      error: 'Não é possível desativar ou rebaixar o único Super Administrador ativo.',
    });
    return;
  }

  let nextHash = existing.passwordHash;
  let nextPasswordChangedAt = existing.passwordLastChangedAt || existing.createdAt;
  let mustChangePassword =
    typeof req.body?.mustChangePassword === 'boolean'
      ? req.body.mustChangePassword
      : Boolean(existing.mustChangePassword);

  if (newPassword.length > 0) {
    const pwdErr = validatePasswordStrength(newPassword, existing.username);
    if (pwdErr) {
      res.status(400).json({ error: pwdErr });
      return;
    }
    nextHash = hashPassword(newPassword);
    nextPasswordChangedAt = new Date().toISOString();
    if (typeof req.body?.mustChangePassword !== 'boolean') {
      mustChangePassword = true;
    }
  }

  let hasMatchingSamba = false;
  stateStore.update((draft) => {
    const target = draft.panelUsers.find((u) => u.id === id);
    if (target) {
      target.fullName = fullName || target.fullName;
      target.email = email || target.email;
      target.profileId = profileId;
      target.groupIds = groupIds;
      target.active = active;
      target.passwordMaxAgeDays = passwordMaxAgeDays;
      target.mustChangePassword = mustChangePassword;
      target.passwordHash = nextHash;
      target.passwordLastChangedAt = nextPasswordChangedAt;

      const matchingSamba = draft.sambaUsers.find(
        (su) => su.username.toLowerCase() === target.username.toLowerCase()
      );
      if (matchingSamba) {
        hasMatchingSamba = true;
        matchingSamba.passwordMaxAgeDays = passwordMaxAgeDays;
        matchingSamba.mustChangePassword = mustChangePassword;
        if (newPassword.length > 0) {
          matchingSamba.passwordLastSet = nextPasswordChangedAt;
        }
      }
    }
  });

  if (!active || newPassword.length > 0) {
    clearTwoFactorTransientStateForUser(id);
    revokeSessionsForUser(id);
  }

  let warning: string | undefined;
  if (hasMatchingSamba && newPassword.length > 0) {
    const smbRes = await syncOsSambaPassword(existing.username, newPassword, req.user?.username);
    if (smbRes.warning) warning = smbRes.warning;
  }

  const next = stateStore.get();
  const updated = next.panelUsers.find((u) => u.id === id)!;
  const safeUser = resolveAuthenticatedUser(updated, next.profiles, next.groups);

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: req.user?.username,
    action: 'rbac.user_updated',
    message: `Conta "${safeUser.username}" atualizada (perfil: ${safeUser.profileName}, validade senha: ${passwordMaxAgeDays > 0 ? `${passwordMaxAgeDays}d` : 'sem expiração'}, troca obrigatória: ${mustChangePassword ? 'sim' : 'não'}).`,
  });

  res.json({ user: safeUser, warning });
});

rbacRouter.delete('/users/:id', requirePermission('rbac:manage'), (req: AuthedRequest, res) => {
  const { id } = req.params;
  if (req.user?.id === id) {
    res.status(400).json({ error: 'Você não pode excluir sua própria conta enquanto conectado.' });
    return;
  }

  const state = stateStore.get();
  const existing = state.panelUsers.find((u) => u.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Usuário não encontrado.' });
    return;
  }

  const remainingSupers = state.panelUsers.filter(
    (u) => u.id !== id && u.active && u.profileId === 'profile-super-admin'
  );
  if (existing.profileId === 'profile-super-admin' && remainingSupers.length === 0) {
    res.status(400).json({ error: 'Não é possível remover o último Super Administrador ativo.' });
    return;
  }

  stateStore.update((draft) => {
    draft.panelUsers = draft.panelUsers.filter((u) => u.id !== id);
  });
  clearTwoFactorTransientStateForUser(id);
  revokeSessionsForUser(id);

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: req.user?.username,
    action: 'rbac.user_deleted',
    message: `Conta do painel "${existing.username}" removida.`,
  });

  res.json({ ok: true });
});

rbacRouter.post('/users/:id/reset-2fa', requirePermission('rbac:manage'), (req: AuthedRequest, res) => {
  const { id } = req.params;
  const state = stateStore.get();
  const existing = state.panelUsers.find((u) => u.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Usuário do painel não encontrado.' });
    return;
  }

  if (!existing.twoFactorEnabled && !existing.twoFactorSecret) {
    res.status(400).json({ error: 'Este usuário não possui autenticação em dois fatores ativa.' });
    return;
  }

  stateStore.update((draft) => {
    const target = draft.panelUsers.find((u) => u.id === id);
    if (!target) return;
    target.twoFactorEnabled = false;
    target.twoFactorSecret = null;
    target.twoFactorEnabledAt = null;
    target.twoFactorRecoveryCodeHashes = [];
    target.twoFactorLastUsedStep = null;
    target.twoFactorPromptSnoozedUntil = null;
  });

  clearTwoFactorTransientStateForUser(id);
  revokeSessionsForUser(id);

  const next = stateStore.get();
  const updated = next.panelUsers.find((u) => u.id === id)!;
  const safeUser = resolveAuthenticatedUser(updated, next.profiles, next.groups);

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: req.user?.username,
    clientIp: req.ip,
    action: 'rbac.user_2fa_reset',
    message: `2FA do usuário "${existing.username}" resetado pelo administrador "${req.user?.username}". Todas as sessões anteriores foram invalidadas.`,
  });

  res.json({ ok: true, user: safeUser, selfReset: req.user?.id === id });
});

rbacRouter.put(
  '/users/:id/session-policy',
  requirePermission('rbac:manage'),
  (req: AuthedRequest, res) => {
    const { id } = req.params;
    const state = stateStore.get();
    const existing = state.panelUsers.find((u) => u.id === id);
    if (!existing) {
      res.status(404).json({ error: 'Usuário do painel não encontrado.' });
      return;
    }

    let nextIdle: number | null;
    let nextMax: number | null;
    try {
      const rawIdle =
        req.body?.sessionIdleTimeoutMinutes === undefined
          ? (existing.sessionIdleTimeoutMinutes ?? null)
          : req.body.sessionIdleTimeoutMinutes;
      const rawMax =
        req.body?.maxConcurrentSessions === undefined
          ? (existing.maxConcurrentSessions ?? null)
          : req.body.maxConcurrentSessions;

      nextIdle = validateSessionIdleTimeout(rawIdle, true);
      nextMax = validateMaxConcurrentSessions(rawMax, true);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Parâmetros de política individual inválidos.',
      });
      return;
    }

    const beforeIdle = existing.sessionIdleTimeoutMinutes ?? null;
    const beforeMax = existing.maxConcurrentSessions ?? null;

    stateStore.update((draft) => {
      const target = draft.panelUsers.find((u) => u.id === id);
      if (!target) return;
      target.sessionIdleTimeoutMinutes = nextIdle;
      target.maxConcurrentSessions = nextMax;
    });

    const keepTokenId = req.user?.id === id ? req.sessionTokenId : undefined;
    const evictedSessionsCount = enforceConcurrentSessionLimit(id, keepTokenId, false);
    const idleExpiredCount = sweepExpiredAndIdleSessions();
    notifySessionPolicyUpdated('user', id);

    const nextState = stateStore.get();
    const updated = nextState.panelUsers.find((u) => u.id === id)!;
    const safeUser = resolveAuthenticatedUser(
      updated,
      nextState.profiles,
      nextState.groups,
      getGlobalSessionPolicy()
    );

    logEngine.record({
      source: 'panel',
      level: 'audit',
      username: req.user?.username,
      clientIp: req.ip,
      action: 'rbac.user_session_policy_updated',
      message: `Regra de sessão de "${existing.username}" alterada: inatividade (${formatIdlePolicyLabel(beforeIdle)} → ${formatIdlePolicyLabel(nextIdle)}), sessões simultâneas (${formatConcurrentPolicyLabel(beforeMax)} → ${formatConcurrentPolicyLabel(nextMax)}).${evictedSessionsCount > 0 ? ` ${evictedSessionsCount} sessão(ões) excedente(s) encerrada(s).` : ''}${idleExpiredCount > 0 ? ` ${idleExpiredCount} sessão(ões) inativa(s) encerrada(s).` : ''}`,
    });

    res.json({
      user: safeUser,
      evictedSessionsCount,
      idleExpiredCount,
    });
  }
);
