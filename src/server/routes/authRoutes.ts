import crypto from 'node:crypto';
import { Router } from 'express';
import { serverConfig } from '../config.ts';
import { stateStore } from '../db/store.ts';
import { hashPassword, validatePasswordStrength, verifyPassword } from '../auth/password.ts';
import { resolveAuthenticatedUser } from '../auth/rbac.ts';
import {
  type AuthedRequest,
  createSession,
  requireAuth,
  revokeSession,
  revokeSessionsForUser,
} from '../auth/session.ts';
import { logEngine } from '../samba/logWatcher.ts';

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

  const pwdError = validatePasswordStrength(password);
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
    message: `Conta inicial Super Administrador "${created.username}" configurada com sucesso.`,
  });

  res.status(201).json({ token, user: authUser });
});

authRouter.post('/login', (req, res) => {
  const username = String(req.body?.username || '').trim().toLowerCase();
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
      const authUser = {
        id: 'env-super-admin',
        username: serverConfig.adminUsernameEnv,
        fullName: 'Administrador de Sistema (ENV)',
        email: 'root@localhost',
        profileId: 'profile-super-admin',
        groupIds: ['group-infra-linux'],
        active: true,
        createdAt: new Date(0).toISOString(),
        lastLoginAt: new Date().toISOString(),
        profileName: superProfile?.name ?? 'Super Administrador',
        groupNames: ['Infraestrutura Linux'],
        effectivePermissions: superProfile?.permissions ?? [],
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

  const stored = state.panelUsers.find((u) => u.username.toLowerCase() === username);
  if (!stored || !stored.active || !verifyPassword(password, stored.passwordHash)) {
    logEngine.record({
      source: 'panel',
      level: 'warn',
      username,
      clientIp: req.ip,
      action: 'auth.login_failed',
      message: `Tentativa de autenticação recusada para usuário "${username}".`,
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
    action: 'auth.login',
    message: `Login realizado por "${authUser.username}" (${authUser.profileName}).`,
  });

  res.json({ token, user: authUser });
});

authRouter.get('/me', requireAuth, (req: AuthedRequest, res) => {
  res.json({ user: req.user });
});

authRouter.post('/logout', requireAuth, (req: AuthedRequest, res) => {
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

authRouter.post('/change-password', requireAuth, (req: AuthedRequest, res) => {
  if (!req.user || req.user.id === 'env-super-admin') {
    res.status(400).json({
      error: 'A senha definida via variável de ambiente deve ser alterada no arquivo de ambiente do servidor.',
    });
    return;
  }

  const currentPassword = String(req.body?.currentPassword || '');
  const newPassword = String(req.body?.newPassword || '');
  const pwdError = validatePasswordStrength(newPassword);
  if (pwdError) {
    res.status(400).json({ error: pwdError });
    return;
  }

  const state = stateStore.get();
  const stored = state.panelUsers.find((u) => u.id === req.user!.id);
  if (!stored || !verifyPassword(currentPassword, stored.passwordHash)) {
    res.status(401).json({ error: 'Senha atual incorreta.' });
    return;
  }

  const nextHash = hashPassword(newPassword);
  stateStore.update((draft) => {
    const target = draft.panelUsers.find((u) => u.id === stored.id);
    if (target) target.passwordHash = nextHash;
  });

  revokeSessionsForUser(stored.id);
  const newToken = createSession(stored.id, false);

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: stored.username,
    clientIp: req.ip,
    action: 'auth.password_changed',
    message: `Senha da conta "${stored.username}" atualizada e sessões anteriores revogadas.`,
  });

  res.json({ ok: true, token: newToken });
});
