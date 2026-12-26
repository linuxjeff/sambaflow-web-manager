import crypto from 'node:crypto';
import type { Response } from 'express';
import { serverConfig } from '../config.ts';
import { stateStore } from '../db/store.ts';
import { logEngine } from '../samba/logWatcher.ts';
import { verifyPassword } from './password.ts';
import type { AuthedRequest } from './session.ts';
import { checkSlidingRateLimit, verifyTotpCode } from './totp.ts';

const REAUTH_WINDOW_MS = 5 * 60 * 1000; // 5 minutes
const REAUTH_USER_MAX_ATTEMPTS = 10;
const REAUTH_IP_MAX_ATTEMPTS = 25;

export type ReauthResult =
  | { ok: true; method: 'password' | 'totp' }
  | {
      ok: false;
      status: number;
      code: 'REAUTH_REQUIRED' | 'REAUTH_INVALID' | 'RATE_LIMITED' | 'SESSION_REVOKED';
      error: string;
      retryAfterSeconds?: number;
    };

function sha256Equal(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function extractReauthCredentials(req: AuthedRequest): {
  password: string;
  totpCode: string;
} {
  const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
  const rawPassword =
    typeof body.reauthPassword === 'string'
      ? body.reauthPassword
      : typeof body.confirmPassword === 'string'
        ? body.confirmPassword
        : req.get('x-reauth-password') ?? '';

  const rawTotp =
    typeof body.reauthTotpCode === 'string'
      ? body.reauthTotpCode
      : typeof body.confirmTotpCode === 'string'
        ? body.confirmTotpCode
        : req.get('x-reauth-totp') ?? '';

  return {
    password: rawPassword,
    totpCode: rawTotp.trim(),
  };
}

/**
 * Verifies the active administrator's identity (current password or 2FA TOTP code)
 * before allowing high-impact security, backup, or TLS operations.
 */
export function verifyAdminReauth(req: AuthedRequest, actionLabel?: string): ReauthResult {
  const user = req.user;
  if (!user) {
    return {
      ok: false,
      status: 401,
      code: 'SESSION_REVOKED',
      error: 'Autenticação obrigatória.',
    };
  }

  const ipRate = checkSlidingRateLimit(
    `reauth-ip:${req.ip || 'unknown'}`,
    REAUTH_IP_MAX_ATTEMPTS,
    REAUTH_WINDOW_MS
  );
  if (!ipRate.allowed) {
    return {
      ok: false,
      status: 429,
      code: 'RATE_LIMITED',
      error: `Muitas tentativas de confirmação de identidade. Aguarde ${ipRate.retryAfterSeconds}s e tente novamente.`,
      retryAfterSeconds: ipRate.retryAfterSeconds,
    };
  }

  const userRate = checkSlidingRateLimit(
    `reauth-user:${user.id}`,
    REAUTH_USER_MAX_ATTEMPTS,
    REAUTH_WINDOW_MS
  );
  if (!userRate.allowed) {
    return {
      ok: false,
      status: 429,
      code: 'RATE_LIMITED',
      error: `Muitas tentativas de confirmação para esta conta. Aguarde ${userRate.retryAfterSeconds}s e tente novamente.`,
      retryAfterSeconds: userRate.retryAfterSeconds,
    };
  }

  const { password, totpCode } = extractReauthCredentials(req);
  if (!password && !totpCode) {
    return {
      ok: false,
      status: 403,
      code: 'REAUTH_REQUIRED',
      error: 'Confirme sua senha atual (ou código 2FA) para concluir esta ação crítica.',
    };
  }

  const actionContext = actionLabel ? ` (${actionLabel})` : '';

  if (user.id === 'env-super-admin') {
    if (!password || !serverConfig.adminPasswordEnv || !sha256Equal(password, serverConfig.adminPasswordEnv)) {
      logEngine.record({
        source: 'panel',
        level: 'warn',
        username: user.username,
        clientIp: req.ip,
        action: 'auth.reauth_failed',
        message: `Falha na confirmação de identidade administrativa para "${user.username}"${actionContext}.`,
      });
      return {
        ok: false,
        status: 403,
        code: 'REAUTH_INVALID',
        error: 'Senha de confirmação incorreta.',
      };
    }
    return { ok: true, method: 'password' };
  }

  const state = stateStore.get();
  const stored = state.panelUsers.find((u) => u.id === user.id);
  if (!stored || !stored.active) {
    return {
      ok: false,
      status: 401,
      code: 'SESSION_REVOKED',
      error: 'Sessão inválida ou conta desativada.',
    };
  }

  if (totpCode) {
    if (!stored.twoFactorEnabled || !stored.twoFactorSecret) {
      return {
        ok: false,
        status: 403,
        code: 'REAUTH_INVALID',
        error: 'Esta conta não possui 2FA ativo. Confirme utilizando sua senha atual.',
      };
    }

    const check = verifyTotpCode(stored.twoFactorSecret, totpCode, stored.twoFactorLastUsedStep);
    if (!check.valid || check.matchedStep === null) {
      logEngine.record({
        source: 'panel',
        level: 'warn',
        username: user.username,
        clientIp: req.ip,
        action: 'auth.reauth_failed',
        message: `Código 2FA inválido na confirmação de ação crítica por "${user.username}"${actionContext}.`,
      });
      return {
        ok: false,
        status: 403,
        code: 'REAUTH_INVALID',
        error: check.replayed
          ? 'Este código 2FA já foi utilizado nesta janela de 30 segundos. Aguarde o próximo código.'
          : 'Código 2FA de confirmação inválido.',
      };
    }

    const matchedStep = check.matchedStep;
    stateStore.update((draft) => {
      const target = draft.panelUsers.find((u) => u.id === stored.id);
      if (target) {
        target.twoFactorLastUsedStep = matchedStep;
      }
    });
    return { ok: true, method: 'totp' };
  }

  if (!verifyPassword(password, stored.passwordHash)) {
    logEngine.record({
      source: 'panel',
      level: 'warn',
      username: user.username,
      clientIp: req.ip,
      action: 'auth.reauth_failed',
      message: `Senha incorreta na confirmação de ação crítica por "${user.username}"${actionContext}.`,
    });
    return {
      ok: false,
      status: 403,
      code: 'REAUTH_INVALID',
      error: 'Senha de confirmação incorreta.',
    };
  }

  return { ok: true, method: 'password' };
}

export function requireReauth(
  req: AuthedRequest,
  res: Response,
  actionLabel?: string
): boolean {
  const result = verifyAdminReauth(req, actionLabel);
  if (!result.ok) {
    if (result.retryAfterSeconds) {
      res.setHeader('Retry-After', String(result.retryAfterSeconds));
    }
    res.status(result.status).json({
      error: result.error,
      code: result.code,
    });
    return false;
  }
  return true;
}
