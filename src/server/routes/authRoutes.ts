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
import { resolveAuthenticatedUser, resolveEffectiveSessionPolicy } from '../auth/rbac.ts';
import {
  type AuthedRequest,
  createSession,
  getGlobalSessionPolicy,
  requireAuth,
  requireAuthAllowPasswordChange,
  revokeSession,
  revokeSessionsForUser,
  touchSessionActivity,
} from '../auth/session.ts';
import {
  buildOtpAuthUri,
  checkSlidingRateLimit,
  checkTwoFactorRateLimit,
  clearPendingTotpSetup,
  clearTwoFactorTransientStateForUser,
  consumeTwoFactorChallenge,
  createPendingTotpSetup,
  createTwoFactorChallenge,
  generateRecoveryCodes,
  getPendingTotpSetup,
  getTwoFactorChallenge,
  isRecoveryCodeFormat,
  recordFailedTwoFactorChallengeAttempt,
  TOTP_CHALLENGE_TTL_MS,
  TOTP_ISSUER,
  TOTP_PENDING_SETUP_TTL_MS,
  TWO_FACTOR_SNOOZE_DAYS,
  verifyAndConsumeRecoveryCode,
  verifyTotpCode,
} from '../auth/totp.ts';
import { logEngine } from '../samba/logWatcher.ts';
import { syncOsSambaPassword } from '../samba/osProvisioner.ts';

export const authRouter = Router();

const USERNAME_RE = /^[a-zA-Z0-9._-]{3,32}$/;
const LOGIN_RATE_WINDOW_MS = 5 * 60 * 1000; // 5 minutes
const LOGIN_IP_MAX_ATTEMPTS = 25;
const LOGIN_USER_MAX_ATTEMPTS = 10;
const DUMMY_PASSWORD_HASH = hashPassword('SambaGuard!DummyTimingGuard99');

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
      groupIds: [],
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
  const ipRate = checkSlidingRateLimit(
    `login-ip:${req.ip || 'unknown'}`,
    LOGIN_IP_MAX_ATTEMPTS,
    LOGIN_RATE_WINDOW_MS
  );
  if (!ipRate.allowed) {
    res.setHeader('Retry-After', String(ipRate.retryAfterSeconds));
    res.status(429).json({
      error: `Muitas tentativas de login a partir deste endereço. Aguarde ${ipRate.retryAfterSeconds}s e tente novamente.`,
    });
    return;
  }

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

  const userRate = checkSlidingRateLimit(
    `login-user:${username}`,
    LOGIN_USER_MAX_ATTEMPTS,
    LOGIN_RATE_WINDOW_MS
  );
  if (!userRate.allowed) {
    res.setHeader('Retry-After', String(userRate.retryAfterSeconds));
    res.status(429).json({
      error: `Muitas tentativas de acesso para esta conta. Aguarde ${userRate.retryAfterSeconds}s e tente novamente.`,
    });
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
        twoFactorEnabled: false,
        twoFactorEnabledAt: null,
        twoFactorRecoveryCodesRemaining: 0,
        twoFactorPromptSnoozedUntil: null,
        twoFactorSetupRequired: false,
        sessionIdleTimeoutMinutes: null,
        maxConcurrentSessions: null,
        effectiveSessionPolicy: resolveEffectiveSessionPolicy({}, getGlobalSessionPolicy()),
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
  // Perform scrypt verification even when account is absent to equalize timing
  const passwordValid = stored
    ? verifyPassword(password, stored.passwordHash)
    : verifyPassword(password, DUMMY_PASSWORD_HASH) && false;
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

    const safeLoggedUsername = username.replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ').slice(0, 64);
    logEngine.record({
      source: 'panel',
      level: 'warn',
      username: safeLoggedUsername,
      clientIp: req.ip,
      action: 'auth.login_failed',
      message: `Tentativa de autenticação recusada para usuário "${safeLoggedUsername}" (${reason}).`,
    });
    res.status(401).json({ error: 'Credenciais inválidas ou conta desativada.' });
    return;
  }

  // If user has 2FA enabled, issue a temporary 5-minute challenge instead of a session token
  if (stored.twoFactorEnabled && stored.twoFactorSecret) {
    const challenge = createTwoFactorChallenge(stored.id, stored.username, req.ip || 'unknown');
    logEngine.record({
      source: 'panel',
      level: 'info',
      username: stored.username,
      clientIp: req.ip,
      action: 'auth.2fa_challenge_issued',
      message: `Credenciais válidas para "${stored.username}"; aguardando verificação em dois fatores (2FA).`,
    });
    res.json({
      requiresTwoFactor: true,
      challengeToken: challenge.token,
      username: stored.username,
      expiresInSeconds: Math.floor(TOTP_CHALLENGE_TTL_MS / 1000),
    });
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

authRouter.post('/login/2fa', (req, res) => {
  const ipKey = `2fa-ip:${req.ip || 'unknown'}`;
  const ipRate = checkTwoFactorRateLimit(ipKey);
  if (!ipRate.allowed) {
    res.setHeader('Retry-After', String(ipRate.retryAfterSeconds));
    res.status(429).json({
      error: `Muitas tentativas de verificação 2FA. Aguarde ${ipRate.retryAfterSeconds}s e tente novamente.`,
    });
    return;
  }

  const challengeToken = String(req.body?.challengeToken || '').trim();
  const rawCode = String(req.body?.code || '').trim();
  const explicitRecovery = req.body?.useRecoveryCode === true;

  if (!challengeToken || !rawCode) {
    res.status(400).json({ error: 'Informe o código de verificação para concluir o acesso.' });
    return;
  }

  const challenge = getTwoFactorChallenge(challengeToken);
  if (!challenge) {
    res.status(401).json({
      error: 'Desafio de verificação expirado ou inválido. Faça login novamente.',
      code: 'CHALLENGE_EXPIRED',
    });
    return;
  }

  const userRate = checkTwoFactorRateLimit(`2fa-user:${challenge.userId}`);
  if (!userRate.allowed) {
    res.setHeader('Retry-After', String(userRate.retryAfterSeconds));
    res.status(429).json({
      error: `Muitas tentativas de verificação para esta conta. Aguarde ${userRate.retryAfterSeconds}s.`,
    });
    return;
  }

  const state = stateStore.get();
  const stored = state.panelUsers.find((u) => u.id === challenge.userId);
  if (!stored || !stored.active || !stored.twoFactorEnabled || !stored.twoFactorSecret) {
    consumeTwoFactorChallenge(challengeToken);
    res.status(401).json({
      error: 'Sessão de verificação inválida. Faça login novamente.',
      code: 'CHALLENGE_EXPIRED',
    });
    return;
  }

  const digitsOnly = rawCode.replace(/[\s-]+/g, '');
  const tryRecovery = explicitRecovery || (!/^\d{6}$/.test(digitsOnly) && isRecoveryCodeFormat(rawCode));

  let usedRecoveryCode = false;
  let matchedStep: number | null = null;
  let nextRecoveryHashes = stored.twoFactorRecoveryCodeHashes ?? [];

  if (tryRecovery) {
    const recCheck = verifyAndConsumeRecoveryCode(rawCode, stored.twoFactorRecoveryCodeHashes);
    if (!recCheck.valid) {
      const attemptState = recordFailedTwoFactorChallengeAttempt(challengeToken);
      logEngine.record({
        source: 'panel',
        level: 'warn',
        username: stored.username,
        clientIp: req.ip,
        action: 'auth.2fa_failed',
        message: `Código de recuperação inválido informado na verificação 2FA de "${stored.username}".`,
      });
      res.status(401).json({
        error: attemptState.exhausted
          ? 'Limite de tentativas excedido. Volte ao login e inicie uma nova verificação.'
          : `Código de recuperação inválido ou já utilizado (${attemptState.remainingAttempts} tentativa(s) restante(s)).`,
        code: attemptState.exhausted ? 'CHALLENGE_EXHAUSTED' : 'INVALID_2FA_CODE',
      });
      return;
    }
    usedRecoveryCode = true;
    nextRecoveryHashes = recCheck.remainingHashes;
  } else {
    const totpCheck = verifyTotpCode(stored.twoFactorSecret, rawCode, stored.twoFactorLastUsedStep);
    if (!totpCheck.valid || totpCheck.matchedStep === null) {
      const attemptState = recordFailedTwoFactorChallengeAttempt(challengeToken);
      logEngine.record({
        source: 'panel',
        level: 'warn',
        username: stored.username,
        clientIp: req.ip,
        action: totpCheck.replayed ? 'auth.2fa_replayed' : 'auth.2fa_failed',
        message: totpCheck.replayed
          ? `Tentativa de reutilização do mesmo código TOTP na janela de 30s para "${stored.username}".`
          : `Código 2FA de 6 dígitos incorreto para "${stored.username}".`,
      });
      res.status(401).json({
        error: attemptState.exhausted
          ? 'Limite de tentativas excedido. Volte ao login e inicie uma nova verificação.'
          : totpCheck.replayed
            ? 'Este código já foi utilizado nesta janela de 30 segundos. Aguarde o próximo código no autenticador.'
            : `Código do autenticador inválido (${attemptState.remainingAttempts} tentativa(s) restante(s)).`,
        code: attemptState.exhausted ? 'CHALLENGE_EXHAUSTED' : 'INVALID_2FA_CODE',
      });
      return;
    }
    matchedStep = totpCheck.matchedStep;
  }

  consumeTwoFactorChallenge(challengeToken);
  const now = new Date().toISOString();
  stateStore.update((draft) => {
    const target = draft.panelUsers.find((u) => u.id === stored.id);
    if (!target) return;
    target.lastLoginAt = now;
    if (usedRecoveryCode) {
      target.twoFactorRecoveryCodeHashes = nextRecoveryHashes;
    } else if (matchedStep !== null) {
      target.twoFactorLastUsedStep = matchedStep;
    }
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
    action: usedRecoveryCode ? 'auth.login_2fa_recovery' : 'auth.login_2fa',
    message: usedRecoveryCode
      ? `Login com 2FA concluído por "${authUser.username}" via código de recuperação (${authUser.twoFactorRecoveryCodesRemaining} restante(s)).`
      : `Login com 2FA (TOTP) concluído por "${authUser.username}" (${authUser.profileName}).`,
  });

  res.json({
    token,
    user: authUser,
    usedRecoveryCode,
    recoveryCodesRemaining: authUser.twoFactorRecoveryCodesRemaining,
  });
});

authRouter.get('/me', requireAuthAllowPasswordChange, (req: AuthedRequest, res) => {
  res.json({ user: req.user });
});

authRouter.post('/ping', requireAuthAllowPasswordChange, (req: AuthedRequest, res) => {
  if (req.sessionTokenId) {
    touchSessionActivity(req.sessionTokenId, false);
  }
  res.json({
    ok: true,
    serverTime: new Date().toISOString(),
    effectiveSessionPolicy: req.user?.effectiveSessionPolicy ?? null,
  });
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

  const ipPwdRate = checkSlidingRateLimit(
    `change-pwd-ip:${req.ip || 'unknown'}`,
    LOGIN_IP_MAX_ATTEMPTS,
    LOGIN_RATE_WINDOW_MS
  );
  if (!ipPwdRate.allowed) {
    res.setHeader('Retry-After', String(ipPwdRate.retryAfterSeconds));
    res.status(429).json({
      error: `Muitas tentativas de alteração de senha a partir deste endereço. Aguarde ${ipPwdRate.retryAfterSeconds}s e tente novamente.`,
    });
    return;
  }

  const pwdRate = checkSlidingRateLimit(
    `change-pwd:${req.user.id}`,
    LOGIN_USER_MAX_ATTEMPTS,
    LOGIN_RATE_WINDOW_MS
  );
  if (!pwdRate.allowed) {
    res.setHeader('Retry-After', String(pwdRate.retryAfterSeconds));
    res.status(429).json({
      error: `Muitas tentativas de alteração de senha. Aguarde ${pwdRate.retryAfterSeconds}s e tente novamente.`,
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

  clearTwoFactorTransientStateForUser(stored.id);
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

// ---------------------------------------------------------------------------
// Self-Service Two-Factor Authentication (2FA / TOTP)
// ---------------------------------------------------------------------------

authRouter.get('/2fa/status', requireAuth, (req: AuthedRequest, res) => {
  const user = req.user!;
  res.json({
    enabled: user.twoFactorEnabled,
    enabledAt: user.twoFactorEnabledAt,
    recoveryCodesRemaining: user.twoFactorRecoveryCodesRemaining,
    promptSnoozedUntil: user.twoFactorPromptSnoozedUntil,
    supported: user.id !== 'env-super-admin',
  });
});

authRouter.post('/2fa/snooze', requireAuth, (req: AuthedRequest, res) => {
  if (!req.user || req.user.id === 'env-super-admin') {
    res.status(400).json({
      error: 'A conta configurada via variável de ambiente não possui preferências persistentes de 2FA.',
    });
    return;
  }
  if (req.user.twoFactorSetupRequired) {
    res.status(403).json({
      error: 'A política de segurança exige 2FA obrigatório para administradores; não é possível adiar.',
      code: 'TWO_FACTOR_SETUP_REQUIRED',
    });
    return;
  }

  const currentUser = req.user;
  const snoozedUntil = new Date(
    Date.now() + TWO_FACTOR_SNOOZE_DAYS * 24 * 60 * 60 * 1000
  ).toISOString();

  stateStore.update((draft) => {
    const target = draft.panelUsers.find((u) => u.id === currentUser.id);
    if (target) {
      target.twoFactorPromptSnoozedUntil = snoozedUntil;
    }
  });

  const refreshed = stateStore.get();
  const updated = refreshed.panelUsers.find((u) => u.id === currentUser.id);
  const authUser = updated
    ? resolveAuthenticatedUser(updated, refreshed.profiles, refreshed.groups)
    : currentUser;

  logEngine.record({
    source: 'panel',
    level: 'info',
    username: currentUser.username,
    clientIp: req.ip,
    action: 'auth.2fa_prompt_snoozed',
    message: `Usuário "${currentUser.username}" adiou o lembrete de configuração 2FA por ${TWO_FACTOR_SNOOZE_DAYS} dias.`,
  });

  res.json({ ok: true, twoFactorPromptSnoozedUntil: snoozedUntil, user: authUser });
});

authRouter.post('/2fa/setup/start', requireAuth, (req: AuthedRequest, res) => {
  if (!req.user || req.user.id === 'env-super-admin') {
    res.status(400).json({
      error: 'Contas definidas por variável de ambiente não suportam 2FA persistente. Utilize uma conta cadastrada no painel.',
    });
    return;
  }

  const state = stateStore.get();
  const stored = state.panelUsers.find((u) => u.id === req.user!.id);
  if (!stored) {
    res.status(404).json({ error: 'Conta do usuário não encontrada.' });
    return;
  }
  if (stored.twoFactorEnabled && stored.twoFactorSecret) {
    res.status(409).json({ error: 'A autenticação em dois fatores já está ativa nesta conta.' });
    return;
  }

  const setup = createPendingTotpSetup(stored.id);
  const otpauthUri = buildOtpAuthUri(stored.username, setup.secret, TOTP_ISSUER);

  res.json({
    secret: setup.secret,
    otpauthUri,
    issuer: TOTP_ISSUER,
    accountName: stored.username,
    expiresInSeconds: Math.floor(TOTP_PENDING_SETUP_TTL_MS / 1000),
  });
});

authRouter.post('/2fa/setup/confirm', requireAuth, (req: AuthedRequest, res) => {
  if (!req.user || req.user.id === 'env-super-admin') {
    res.status(400).json({ error: 'Conta não suportada para 2FA.' });
    return;
  }

  const rate = checkTwoFactorRateLimit(`2fa-setup:${req.user.id}`);
  if (!rate.allowed) {
    res.setHeader('Retry-After', String(rate.retryAfterSeconds));
    res.status(429).json({
      error: `Muitas tentativas de confirmação. Aguarde ${rate.retryAfterSeconds}s.`,
    });
    return;
  }

  const pending = getPendingTotpSetup(req.user.id);
  if (!pending) {
    res.status(400).json({
      error: 'O QR Code de configuração expirou. Gere um novo código para continuar.',
    });
    return;
  }

  const code = String(req.body?.code || '').trim();
  const verification = verifyTotpCode(pending.secret, code, null);
  if (!verification.valid || verification.matchedStep === null) {
    res.status(400).json({
      error: 'Código de 6 dígitos incorreto. Confira o horário do dispositivo e tente novamente.',
    });
    return;
  }

  const { plainCodes, hashedCodes } = generateRecoveryCodes(8);
  const now = new Date().toISOString();

  stateStore.update((draft) => {
    const target = draft.panelUsers.find((u) => u.id === req.user!.id);
    if (!target) return;
    target.twoFactorEnabled = true;
    target.twoFactorSecret = pending.secret;
    target.twoFactorEnabledAt = now;
    target.twoFactorRecoveryCodeHashes = hashedCodes;
    target.twoFactorLastUsedStep = verification.matchedStep;
    target.twoFactorPromptSnoozedUntil = null;
  });

  clearPendingTotpSetup(req.user.id);

  const refreshed = stateStore.get();
  const updated = refreshed.panelUsers.find((u) => u.id === req.user!.id)!;
  const authUser = resolveAuthenticatedUser(updated, refreshed.profiles, refreshed.groups);

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: authUser.username,
    clientIp: req.ip,
    action: 'auth.2fa_enabled',
    message: `Autenticação em dois fatores (2FA / TOTP) ativada por "${authUser.username}" com 8 códigos de recuperação.`,
  });

  res.json({ ok: true, user: authUser, recoveryCodes: plainCodes });
});

authRouter.post('/2fa/recovery-codes/regenerate', requireAuth, (req: AuthedRequest, res) => {
  if (!req.user || req.user.id === 'env-super-admin') {
    res.status(400).json({ error: 'Conta não suportada para 2FA.' });
    return;
  }

  const rate = checkTwoFactorRateLimit(`2fa-regen:${req.user.id}`);
  if (!rate.allowed) {
    res.setHeader('Retry-After', String(rate.retryAfterSeconds));
    res.status(429).json({
      error: `Muitas tentativas. Aguarde ${rate.retryAfterSeconds}s.`,
    });
    return;
  }

  const currentPassword = String(req.body?.currentPassword || '');
  const code = String(req.body?.code || '').trim();

  const state = stateStore.get();
  const stored = state.panelUsers.find((u) => u.id === req.user!.id);
  if (!stored || !stored.twoFactorEnabled || !stored.twoFactorSecret) {
    res.status(400).json({ error: 'A autenticação em dois fatores não está ativa nesta conta.' });
    return;
  }

  if (!verifyPassword(currentPassword, stored.passwordHash)) {
    res.status(401).json({ error: 'Senha atual incorreta.' });
    return;
  }

  const verification = verifyTotpCode(stored.twoFactorSecret, code, stored.twoFactorLastUsedStep);
  if (!verification.valid || verification.matchedStep === null) {
    res.status(401).json({
      error: verification.replayed
        ? 'Este código de 6 dígitos já foi usado nesta janela de 30 segundos. Aguarde o próximo código.'
        : 'Código de 6 dígitos do autenticador inválido.',
    });
    return;
  }

  const { plainCodes, hashedCodes } = generateRecoveryCodes(8);

  stateStore.update((draft) => {
    const target = draft.panelUsers.find((u) => u.id === stored.id);
    if (!target) return;
    target.twoFactorRecoveryCodeHashes = hashedCodes;
    target.twoFactorLastUsedStep = verification.matchedStep;
  });

  const refreshed = stateStore.get();
  const updated = refreshed.panelUsers.find((u) => u.id === stored.id)!;
  const authUser = resolveAuthenticatedUser(updated, refreshed.profiles, refreshed.groups);

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: authUser.username,
    clientIp: req.ip,
    action: 'auth.2fa_recovery_regenerated',
    message: `Novos 8 códigos de recuperação 2FA gerados por "${authUser.username}" (códigos anteriores invalidados).`,
  });

  res.json({ ok: true, user: authUser, recoveryCodes: plainCodes });
});

authRouter.post('/2fa/disable', requireAuth, (req: AuthedRequest, res) => {
  if (!req.user || req.user.id === 'env-super-admin') {
    res.status(400).json({ error: 'Conta não suportada para 2FA.' });
    return;
  }
  if (
    getGlobalSessionPolicy().requireAdminTwoFactor &&
    req.user.effectivePermissions.includes('rbac:manage')
  ) {
    res.status(403).json({
      error:
        'Não é possível desativar o 2FA enquanto a política de 2FA obrigatório para administradores estiver ativa.',
      code: 'TWO_FACTOR_MANDATORY',
    });
    return;
  }

  const rate = checkTwoFactorRateLimit(`2fa-disable:${req.user.id}`);
  if (!rate.allowed) {
    res.setHeader('Retry-After', String(rate.retryAfterSeconds));
    res.status(429).json({
      error: `Muitas tentativas. Aguarde ${rate.retryAfterSeconds}s.`,
    });
    return;
  }

  const currentPassword = String(req.body?.currentPassword || '');
  const code = String(req.body?.code || '').trim();
  const explicitRecovery = req.body?.useRecoveryCode === true;

  const state = stateStore.get();
  const stored = state.panelUsers.find((u) => u.id === req.user!.id);
  if (!stored || !stored.twoFactorEnabled || !stored.twoFactorSecret) {
    res.status(400).json({ error: 'A autenticação em dois fatores já está desativada.' });
    return;
  }

  if (!verifyPassword(currentPassword, stored.passwordHash)) {
    res.status(401).json({ error: 'Senha atual incorreta.' });
    return;
  }

  const digitsOnly = code.replace(/[\s-]+/g, '');
  const tryRecovery = explicitRecovery || (!/^\d{6}$/.test(digitsOnly) && isRecoveryCodeFormat(code));

  if (tryRecovery) {
    const recCheck = verifyAndConsumeRecoveryCode(code, stored.twoFactorRecoveryCodeHashes);
    if (!recCheck.valid) {
      res.status(401).json({ error: 'Código de recuperação inválido ou já utilizado.' });
      return;
    }
  } else {
    const verification = verifyTotpCode(stored.twoFactorSecret, code, stored.twoFactorLastUsedStep);
    if (!verification.valid) {
      res.status(401).json({
        error: verification.replayed
          ? 'Este código já foi utilizado nesta janela de 30 segundos. Aguarde o próximo código.'
          : 'Código do autenticador inválido.',
      });
      return;
    }
  }

  stateStore.update((draft) => {
    const target = draft.panelUsers.find((u) => u.id === stored.id);
    if (!target) return;
    target.twoFactorEnabled = false;
    target.twoFactorSecret = null;
    target.twoFactorEnabledAt = null;
    target.twoFactorRecoveryCodeHashes = [];
    target.twoFactorLastUsedStep = null;
    target.twoFactorPromptSnoozedUntil = null;
  });

  clearTwoFactorTransientStateForUser(stored.id);
  revokeSessionsForUser(stored.id);
  const newToken = createSession(stored.id, false);

  const refreshed = stateStore.get();
  const updated = refreshed.panelUsers.find((u) => u.id === stored.id)!;
  const authUser = resolveAuthenticatedUser(updated, refreshed.profiles, refreshed.groups);

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: authUser.username,
    clientIp: req.ip,
    action: 'auth.2fa_disabled',
    message: `Autenticação em dois fatores (2FA) desativada por "${authUser.username}".`,
  });

  res.json({ ok: true, token: newToken, user: authUser });
});
