import crypto from 'node:crypto';

const SCRYPT_KEYLEN = 64;
const SCRYPT_COST = 16384;
const SCRYPT_BLOCK_SIZE = 8;
const SCRYPT_PARALLELIZATION = 1;

export const DEFAULT_PASSWORD_MAX_AGE_DAYS = 30;
export const MAX_PASSWORD_AGE_DAYS = 3650;

export function sanitizePasswordMaxAgeDays(
  value: unknown,
  fallback = DEFAULT_PASSWORD_MAX_AGE_DAYS
): number {
  if (value === undefined || value === null || value === '') return fallback;
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || !Number.isInteger(parsed)) {
    throw new Error('A vida útil da senha deve ser um número inteiro de dias (0 para sem expiração).');
  }
  if (parsed < 0 || parsed > MAX_PASSWORD_AGE_DAYS) {
    throw new Error(`A vida útil da senha deve estar entre 0 e ${MAX_PASSWORD_AGE_DAYS} dias.`);
  }
  return parsed;
}

export function computePasswordExpiration(
  lastChangedIso: string,
  maxAgeDays: number
): {
  passwordExpiresAt: string | null;
  passwordExpired: boolean;
  passwordDaysRemaining: number | null;
} {
  if (!maxAgeDays || maxAgeDays <= 0) {
    return {
      passwordExpiresAt: null,
      passwordExpired: false,
      passwordDaysRemaining: null,
    };
  }

  const baseMs = Date.parse(lastChangedIso) || Date.now();
  const expiresMs = baseMs + maxAgeDays * 24 * 60 * 60 * 1000;
  const remainingMs = expiresMs - Date.now();
  const daysRemaining = Math.ceil(remainingMs / (24 * 60 * 60 * 1000));

  return {
    passwordExpiresAt: new Date(expiresMs).toISOString(),
    passwordExpired: remainingMs <= 0,
    passwordDaysRemaining: remainingMs <= 0 ? 0 : daysRemaining,
  };
}

export function validatePasswordStrength(password: string, username?: string): string | null {
  if (typeof password !== 'string' || password.length < 8) {
    return 'A senha deve possuir no mínimo 8 caracteres.';
  }
  if (password.length > 128) {
    return 'A senha não pode exceder 128 caracteres.';
  }
  if (!/[A-Z]/.test(password)) {
    return 'A senha forte deve conter ao menos uma letra maiúscula (A-Z).';
  }
  if (!/[a-z]/.test(password)) {
    return 'A senha forte deve conter ao menos uma letra minúscula (a-z).';
  }
  if (!/[0-9]/.test(password)) {
    return 'A senha forte deve conter ao menos um número (0-9).';
  }
  if (!/[^A-Za-z0-9\s]/.test(password)) {
    return 'A senha forte deve conter ao menos um caractere especial (ex.: !@#$%&*).';
  }
  if (/\s/.test(password)) {
    return 'A senha não deve conter espaços em branco.';
  }
  if (username && username.trim().length >= 3) {
    const cleanUser = username.trim().toLowerCase();
    if (password.toLowerCase().includes(cleanUser)) {
      return 'A senha não pode conter o nome de usuário.';
    }
  }
  return null;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_COST,
    r: SCRYPT_BLOCK_SIZE,
    p: SCRYPT_PARALLELIZATION,
  });
  return `scrypt$${salt}$${derived.toString('hex')}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  if (!storedHash || typeof password !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, hexDigest] = parts;
  if (!salt || !hexDigest) return false;

  try {
    const expected = Buffer.from(hexDigest, 'hex');
    const actual = crypto.scryptSync(password, salt, expected.length, {
      N: SCRYPT_COST,
      r: SCRYPT_BLOCK_SIZE,
      p: SCRYPT_PARALLELIZATION,
    });
    if (actual.length !== expected.length) return false;
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}
