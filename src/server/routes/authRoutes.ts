import crypto from 'node:crypto';
import { Router } from 'express';
import { serverConfig } from '../config.ts';
import { stateStore } from '../db/store.ts';
import {
  DEFAULT_PASSWORD_MAX_AGE_DAYS,
  hashPassword,
  validatePasswordStrength,
  verifyPassword,
} from '../auth/password.ts';
import { resolveAuthenticatedUser } from '../auth/rbac.ts';
import {
  type AuthedRequest,
  createSession,
  requireAuthAllowPasswordChange,
  revokeSession,
  revokeSessionsForUser,
} from '../auth/session.ts';
import { logEngine } from '../samba/logWatcher.ts';
import { syncOsSambaPassword } from '../samba/osProvisioner.ts';

export const authRouter = Router();

const USERNAME_RE = /^[a-zA-Z0-9._-]{3,32}$/;

authRouter.get('/status', (_req, res) => {
  const state = stateStore.get();
  const hasEnvAdmin = serverConfig.adminPasswordEnv.length > 0;
  const requiresInitialSetup = !hasEnvAdmin && state.panelUsers.length === 0;

  res.json({
    requiresInitialSetup,
    hasEnvAdmin,
    mode: serverConfig.mode,
    defaultPasswordMaxAgeDays: DEFAULT_PASSWORD_MAX_AGE_DAYS,
  });
});

/**
 * One-time bootstrap endpoint to claim the initial Super Administrator account.
 * Permanently locked once at least one panel user exists or ADMIN_PASSWORD env is set.
 */
authRouter.post('/setup', (req, res) => {
  const state = stateStore.get();
  if (serverConfig.adminPasswordEnv.length > 0 || state.panelUsers.length > 0) {
    res.status(409).json({
      error: 'A configuração inicial do administrador já foi concluída.',
    });
    return;
  }

  const username = String(req.body?.username || '').trim().toLowerCase();
  const fullName = String(req.body?.fullName || '').trim() || 'Administrador Principal';
  const email = String(req.body?.email || '').trim() || `${username}@localhost`;
  const password = String(req.body?.password || '');

  if (!USERNAME_RE.test(username)) {
    res.status(400).json({
      error: 'Usuário deve ter entre 3 e 32 caracteres (letras, números, ".", "_" ou "-").',
    });
    return;
  }

  const pwdError = validatePasswordStrength(password, username);
  if (pwdError) {
    res.status(400).json({ error: pwdError });
    return;
  }

  const now = new Date().toISOString();
  const newUserId = `u-${crypto.randomUUID()}`;
  const passwordHash = hashPassword(password);

  stateStore.update((draft) => {
    if (draft.panelUsers.length > 0) return;
    draft.panelUsers.push({
      id: newUserId,
      username,
      fullName,
      email,
      profileId: 'profile-super-admin',
      groupIds: ['group-infra-linux'],
      active: true,
      mustChangePassword: false,
      passwordMaxAgeDays: DEFAULT_PASSWORD_MAX_AGE_DAYS,
      passwordLastChangedAt: now,
      createdAt: now,
      lastLoginAt: now,
      passwordHash,
    });
  });

  const updated = stateStore.get();
  const created = updated.panelUsers.find((u) => u.id === newUserId);
  if (!created) {
    res.status(409).json({ error: 'Conta administrativa já inicializada.' });
    return;
  }

  const token = createSession(created.id, false);
  const authUser = resolveAuthenticatedUser(created, updated.profiles, updated.groups);

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: created.username,
    clientIp: req.ip,
    action: 'auth.initial_setup',
    message: `Conta inicial Super Administrador "${created.username}" configurada (expiração padrão: ${DEFAULT_PASSWORD_MAX_AGE_DAYS} dias).`,
  });

  res.status(201).json({ token, user: authUser });
});

function normalizeForHint(value: string): string {
  return value
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim()
    .replace(/\s+/g, '.');
}

authRouter.post('/login', (req, res) => {
  const rawInput = String(req.body?.username || '').trim();
  // Strip optional Windows/SMB domain prefix (e.g. WORKGROUP\usuario)
  const stripped = rawInput.includes('\\')
    ? rawInput.slice(rawInput.lastIndexOf('\\') + 1).trim()
    : rawInput;
  const username = stripped.toLowerCase();
  const password = String(req.body?.password || '');

  if (!username || !password) {
    res.status(400).json({ error: 'Informe usuário e senha.' });
    return;
  }

  const state = stateStore.get();

  // Check environment override admin credentials first (constant-time compare)
  if (
    serverConfig.adminPasswordEnv.length > 0 &&
    username === serverConfig.adminUsernameEnv.toLowerCase()
  ) {
    const a = Buffer.from(password);
    const b = Buffer.from(serverConfig.adminPasswordEnv);
    if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
      const token = createSession('env-super-admin', true);
      const superProfile = state.profiles.find((p) => p.id === 'profile-super-admin');
      const epoch = new Date(0).toISOString();
      const authUser = {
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
      };

      logEngine.record({
        source: 'panel',
        level: 'audit',
        username: authUser.username,
        clientIp: req.ip,
        action: 'auth.login',
        message: `Sessão administrativa iniciada por "${authUser.username}".`,
      });

      res.json({ token, user: authUser });
      return;
    }
  }

  const stored = state.panelUsers.find(
    (u) =>
      u.username.toLowerCase() === username ||
      (u.email && u.email.trim().toLowerCase() === username)
  );
  const passwordValid = stored ? verifyPassword(password, stored.passwordHash) : false;
  if (!stored || !stored.active || !passwordValid) {
    let reason = 'usuário não cadastrado para acesso Web';
    if (!stored) {
      const normalizedInput = normalizeForHint(username);
      const existsInSamba = state.sambaUsers.find(
        (u) =>
          u.username.toLowerCase() === username ||
          normalizeForHint(u.fullName) === normalizedInput
      );
      if (existsInSamba) {
        const hasWebAccount = state.panelUsers.some(
          (p) => p.username.toLowerCase() === existsInSamba.username.toLowerCase()
        );
        reason = hasWebAccount
          ? `login digitado não confere com a conta cadastrada (use o login exato "${existsInSamba.username}")`
          : `conta "${existsInSamba.username}" existe apenas no Samba sem acesso Web habilitado (ative em Usuários e Permissões)`;
      } else {
        const firstToken = normalizedInput.split(/[._@-]/)[0] || '';
        const similarPanel = state.panelUsers.find(
          (u) =>
            normalizeForHint(u.fullName) === normalizedInput ||
            (firstToken.length >= 3 && u.username.toLowerCase().startsWith(firstToken))
        );
        const activeWebCount = state.panelUsers.filter((u) => u.active).length;
        reason = similarPanel
          ? `usuário não cadastrado para acesso Web (dica: conta semelhante encontrada com login "${similarPanel.username}"; contas Web ativas: ${activeWebCount})`
          : `usuário não cadastrado para acesso Web (contas Web ativas no banco: ${activeWebCount})`;
      }
    } else if (!stored.active) {
      reason = 'conta Web desativada';
    } else {
      reason = 'senha incorreta';
    }

    logEngine.record({
      source: 'panel',
      level: 'warn',
      username,
      clientIp: req.ip,
      action: 'auth.login_failed',
      message: `Tentativa de autenticação recusada para usuário "${username}" (${reason}).`,
    });
    res.status(401).json({ error: 'Credenciais inválidas ou conta desativada.' });
    return;
  }

  const now = new Date().toISOString();
  stateStore.update((draft) => {
    const target = draft.panelUsers.find((u) => u.id === stored.id);
    if (target) target.lastLoginAt = now;
  });

  const refreshed = stateStore.get();
  const userRecord = refreshed.panelUsers.find((u) => u.id === stored.id)!;
  const authUser = resolveAuthenticatedUser(userRecord, refreshed.profiles, refreshed.groups);
  const token = createSession(userRecord.id, false);

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: authUser.username,
    clientIp: req.ip,
    action: authUser.passwordChangeRequired ? 'auth.login_password_change_required' : 'auth.login',
    message: authUser.passwordChangeRequired
      ? `Login de "${authUser.username}" exige troca obrigatória de senha (${authUser.passwordExpired ? 'senha expirada' : 'primeiro acesso'}).`
      : `Login realizado por "${authUser.username}" (${authUser.profileName}).`,
  });

  res.json({ token, user: authUser });
});

authRouter.get('/me', requireAuthAllowPasswordChange, (req: AuthedRequest, res) => {
  res.json({ user: req.user });
});

authRouter.post('/logout', requireAuthAllowPasswordChange, (req: AuthedRequest, res) => {
  if (req.authToken) {
    revokeSession(req.authToken);
  }
  logEngine.record({
    source: 'panel',
    level: 'info',
    username: req.user?.username,
    clientIp: req.ip,
    action: 'auth.logout',
    message: `Sessão encerrada por "${req.user?.username}".`,
  });
  res.json({ ok: true });
});

authRouter.post('/change-password', requireAuthAllowPasswordChange, async (req: AuthedRequest, res) => {
  if (!req.user || req.user.id === 'env-super-admin') {
    res.status(400).json({
      error: 'A senha definida via variável de ambiente deve ser alterada no arquivo de ambiente do servidor.',
    });
    return;
  }

  const currentPassword = String(req.body?.currentPassword || '');
  const newPassword = String(req.body?.newPassword || '');

  const state = stateStore.get();
  const stored = state.panelUsers.find((u) => u.id === req.user!.id);
  if (!stored || !verifyPassword(currentPassword, stored.passwordHash)) {
    res.status(401).json({ error: 'Senha atual incorreta.' });
    return;
  }

  if (currentPassword === newPassword) {
    res.status(400).json({ error: 'A nova senha deve ser diferente da senha atual.' });
    return;
  }

  const pwdError = validatePasswordStrength(newPassword, stored.username);
  if (pwdError) {
    res.status(400).json({ error: pwdError });
    return;
  }

  const now = new Date().toISOString();
  const nextHash = hashPassword(newPassword);
  let hasSambaAccount = false;

  stateStore.update((draft) => {
    const target = draft.panelUsers.find((u) => u.id === stored.id);
    if (target) {
      target.passwordHash = nextHash;
      target.mustChangePassword = false;
      target.passwordLastChangedAt = now;
    }
    const matchingSamba = draft.sambaUsers.find(
      (su) => su.username.toLowerCase() === stored.username.toLowerCase()
    );
    if (matchingSamba) {
      hasSambaAccount = true;
      matchingSamba.mustChangePassword = false;
      matchingSamba.passwordLastSet = now;
    }
  });

  let warning: string | undefined;
  if (hasSambaAccount) {
    const smbRes = await syncOsSambaPassword(stored.username, newPassword, stored.username);
    if (smbRes.warning) warning = smbRes.warning;
  }

  revokeSessionsForUser(stored.id);
  const newToken = createSession(stored.id, false);
  const refreshed = stateStore.get();
  const updatedRecord = refreshed.panelUsers.find((u) => u.id === stored.id)!;
  const authUser = resolveAuthenticatedUser(updatedRecord, refreshed.profiles, refreshed.groups);

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: stored.username,
    clientIp: req.ip,
    action: 'auth.password_changed',
    message: `Senha da conta "${stored.username}" atualizada com sucesso${hasSambaAccount ? ' (Web + Samba/SMB)' : ''} (próxima expiração: ${authUser.passwordMaxAgeDays > 0 ? `${authUser.passwordMaxAgeDays} dias` : 'sem expiração'}).`,
  });

  res.json({ ok: true, token: newToken, user: authUser, warning });
});
