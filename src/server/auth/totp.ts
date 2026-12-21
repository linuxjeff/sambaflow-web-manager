import crypto from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export const TOTP_ISSUER = 'SambaGuard';
export const TOTP_PERIOD_SECONDS = 30;
export const TOTP_DIGITS = 6;
export const TOTP_CHALLENGE_TTL_MS = 5 * 60 * 1000; // 5 minutes
export const TOTP_CHALLENGE_MAX_ATTEMPTS = 5;
export const TOTP_PENDING_SETUP_TTL_MS = 15 * 60 * 1000; // 15 minutes
export const TWO_FACTOR_SNOOZE_DAYS = 3;
export const RECOVERY_CODE_COUNT = 8;

const RATE_LIMIT_WINDOW_MS = 5 * 60 * 1000; // 5 minutes
const RATE_LIMIT_MAX_ATTEMPTS = 12;

export function base32Encode(buffer: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(encoded: string): Buffer {
  const cleaned = encoded.toUpperCase().replace(/[\s=-]+/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const char of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) {
      throw new Error('Segredo Base32 inválido.');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function generateTotpSecret(): string {
  return base32Encode(crypto.randomBytes(20)); // 160-bit RFC 6238 secret
}

export function buildOtpAuthUri(
  username: string,
  secretBase32: string,
  issuer: string = TOTP_ISSUER
): string {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(username)}`;
  const params = new URLSearchParams({
    secret: secretBase32,
    issuer,
    algorithm: 'SHA1',
    digits: String(TOTP_DIGITS),
    period: String(TOTP_PERIOD_SECONDS),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

export function getCurrentTotpStep(nowMs: number = Date.now()): number {
  return Math.floor(nowMs / 1000 / TOTP_PERIOD_SECONDS);
}

export function computeTotpAtStep(secretBase32: string, step: number): string {
  const key = base32Decode(secretBase32);
  const counter = Buffer.alloc(8);
  const high = Math.floor(step / 0x100000000);
  const low = step >>> 0;
  counter.writeUInt32BE(high, 0);
  counter.writeUInt32BE(low, 4);

  const hmac = crypto.createHmac('sha1', key).update(counter).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const mod = 10 ** TOTP_DIGITS;
  return String(binary % mod).padStart(TOTP_DIGITS, '0');
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf-8');
  const bufB = Buffer.from(b, 'utf-8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function sanitizeTotpCode(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  return raw.replace(/[\s-]+/g, '').trim();
}

export interface TotpVerifyResult {
  valid: boolean;
  matchedStep: number | null;
  replayed: boolean;
}

/**
 * Verifies a 6-digit TOTP code using constant-time comparison across the
 * drift window (default ±1 step = ±30s) and rejects replayed codes for
 * steps <= lastUsedStep.
 */
export function verifyTotpCode(
  secretBase32: string,
  rawCode: unknown,
  lastUsedStep: number | null | undefined,
  windowSteps = 1,
  nowMs: number = Date.now()
): TotpVerifyResult {
  const code = sanitizeTotpCode(rawCode);
  if (!/^\d{6}$/.test(code)) {
    return { valid: false, matchedStep: null, replayed: false };
  }

  const currentStep = getCurrentTotpStep(nowMs);
  let matchedStep: number | null = null;

  // Evaluate every step in the window without early exit to preserve constant timing.
  for (let delta = -windowSteps; delta <= windowSteps; delta += 1) {
    const candidateStep = currentStep + delta;
    if (candidateStep < 0) continue;
    const expected = computeTotpAtStep(secretBase32, candidateStep);
    if (constantTimeStringEqual(code, expected)) {
      matchedStep = candidateStep;
    }
  }

  if (matchedStep === null) {
    return { valid: false, matchedStep: null, replayed: false };
  }

  if (typeof lastUsedStep === 'number' && matchedStep <= lastUsedStep) {
    return { valid: false, matchedStep, replayed: true };
  }

  return { valid: true, matchedStep, replayed: false };
}

export function normalizeRecoveryCode(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  return raw.toUpperCase().replace(/[^A-Z0-9]/g, '');
}

export function isRecoveryCodeFormat(raw: unknown): boolean {
  const normalized = normalizeRecoveryCode(raw);
  return normalized.length === 8;
}

function hashRecoveryCode(normalizedCode: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(normalizedCode, salt, 32).toString('hex');
  return `r1:${salt}:${derived}`;
}

function verifyRecoveryCodeHash(normalizedCode: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 3 || parts[0] !== 'r1') return false;
  const [, salt, storedHex] = parts;
  if (!salt || !storedHex) return false;
  const derived = crypto.scryptSync(normalizedCode, salt, 32);
  const storedBuf = Buffer.from(storedHex, 'hex');
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

function randomRecoveryCode(): string {
  let raw = '';
  for (let i = 0; i < 8; i += 1) {
    const idx = crypto.randomInt(0, RECOVERY_ALPHABET.length);
    raw += RECOVERY_ALPHABET[idx];
  }
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}`;
}

export function generateRecoveryCodes(count: number = RECOVERY_CODE_COUNT): {
  plainCodes: string[];
  hashedCodes: string[];
} {
  const unique = new Set<string>();
  while (unique.size < count) {
    unique.add(randomRecoveryCode());
  }
  const plainCodes = Array.from(unique);
  const hashedCodes = plainCodes.map((code) => hashRecoveryCode(normalizeRecoveryCode(code)));
  return { plainCodes, hashedCodes };
}

export function verifyAndConsumeRecoveryCode(
  rawInput: unknown,
  storedHashes: string[] | undefined
): { valid: boolean; remainingHashes: string[] } {
  const normalized = normalizeRecoveryCode(rawInput);
  if (normalized.length !== 8 || !Array.isArray(storedHashes) || storedHashes.length === 0) {
    return { valid: false, remainingHashes: storedHashes ?? [] };
  }

  let matchedIndex = -1;
  // Evaluate all stored hashes without early return to avoid leaking index timing.
  for (let i = 0; i < storedHashes.length; i += 1) {
    if (verifyRecoveryCodeHash(normalized, storedHashes[i])) {
      matchedIndex = i;
    }
  }

  if (matchedIndex === -1) {
    return { valid: false, remainingHashes: storedHashes };
  }

  const remainingHashes = storedHashes.filter((_, idx) => idx !== matchedIndex);
  return { valid: true, remainingHashes };
}

// ---------------------------------------------------------------------------
// Pending 2FA Login Challenges (5-min TTL, max attempts, rate limiting)
// ---------------------------------------------------------------------------

export interface TwoFactorChallengeRecord {
  token: string;
  userId: string;
  username: string;
  clientIp: string;
  createdAt: number;
  expiresAt: number;
  attempts: number;
}

const activeChallenges = new Map<string, TwoFactorChallengeRecord>();
const verifyRateLimitBuckets = new Map<string, number[]>();

interface PendingTotpSetup {
  userId: string;
  secret: string;
  createdAt: number;
  expiresAt: number;
}

const pendingSetups = new Map<string, PendingTotpSetup>();

function pruneExpiredChallenges(now: number = Date.now()): void {
  for (const [token, rec] of activeChallenges.entries()) {
    if (rec.expiresAt <= now) {
      activeChallenges.delete(token);
    }
  }
}

function pruneExpiredSetups(now: number = Date.now()): void {
  for (const [userId, rec] of pendingSetups.entries()) {
    if (rec.expiresAt <= now) {
      pendingSetups.delete(userId);
    }
  }
}

function pruneRateLimitBuckets(now: number, maxWindowMs: number): void {
  if (verifyRateLimitBuckets.size < 256) return;
  for (const [k, timestamps] of verifyRateLimitBuckets.entries()) {
    const fresh = timestamps.filter((ts) => now - ts < maxWindowMs);
    if (fresh.length === 0) {
      verifyRateLimitBuckets.delete(k);
    } else {
      verifyRateLimitBuckets.set(k, fresh);
    }
  }
}

export function checkSlidingRateLimit(
  key: string,
  maxAttempts: number,
  windowMs: number,
  now: number = Date.now()
): {
  allowed: boolean;
  retryAfterSeconds: number;
} {
  pruneRateLimitBuckets(now, Math.max(windowMs, RATE_LIMIT_WINDOW_MS));
  const existing = verifyRateLimitBuckets.get(key) ?? [];
  const fresh = existing.filter((ts) => now - ts < windowMs);
  if (fresh.length >= maxAttempts) {
    const oldest = fresh[0] ?? now;
    const retryAfterSeconds = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
    verifyRateLimitBuckets.set(key, fresh);
    return { allowed: false, retryAfterSeconds };
  }
  fresh.push(now);
  verifyRateLimitBuckets.set(key, fresh);
  return { allowed: true, retryAfterSeconds: 0 };
}

export function checkTwoFactorRateLimit(key: string, now: number = Date.now()): {
  allowed: boolean;
  retryAfterSeconds: number;
} {
  return checkSlidingRateLimit(key, RATE_LIMIT_MAX_ATTEMPTS, RATE_LIMIT_WINDOW_MS, now);
}

export function createTwoFactorChallenge(
  userId: string,
  username: string,
  clientIp: string
): TwoFactorChallengeRecord {
  const now = Date.now();
  pruneExpiredChallenges(now);

  // Limit active challenges per user to avoid unbounded memory growth
  let userCount = 0;
  let oldestUserToken: string | null = null;
  let oldestUserCreated = Infinity;
  for (const [token, rec] of activeChallenges.entries()) {
    if (rec.userId === userId) {
      userCount += 1;
      if (rec.createdAt < oldestUserCreated) {
        oldestUserCreated = rec.createdAt;
        oldestUserToken = token;
      }
    }
  }
  if (userCount >= 5 && oldestUserToken) {
    activeChallenges.delete(oldestUserToken);
  }

  const token = crypto.randomBytes(32).toString('base64url');
  const record: TwoFactorChallengeRecord = {
    token,
    userId,
    username,
    clientIp,
    createdAt: now,
    expiresAt: now + TOTP_CHALLENGE_TTL_MS,
    attempts: 0,
  };
  activeChallenges.set(token, record);
  return record;
}

export function getTwoFactorChallenge(token: string): TwoFactorChallengeRecord | null {
  const now = Date.now();
  pruneExpiredChallenges(now);
  if (!token || typeof token !== 'string') return null;
  const rec = activeChallenges.get(token);
  if (!rec) return null;
  if (rec.expiresAt <= now) {
    activeChallenges.delete(token);
    return null;
  }
  return rec;
}

export function recordFailedTwoFactorChallengeAttempt(token: string): {
  exhausted: boolean;
  remainingAttempts: number;
} {
  const rec = activeChallenges.get(token);
  if (!rec) return { exhausted: true, remainingAttempts: 0 };
  rec.attempts += 1;
  const remaining = Math.max(0, TOTP_CHALLENGE_MAX_ATTEMPTS - rec.attempts);
  if (remaining === 0) {
    activeChallenges.delete(token);
    return { exhausted: true, remainingAttempts: 0 };
  }
  return { exhausted: false, remainingAttempts: remaining };
}

export function consumeTwoFactorChallenge(token: string): void {
  activeChallenges.delete(token);
}

export function createPendingTotpSetup(userId: string): PendingTotpSetup {
  const now = Date.now();
  pruneExpiredSetups(now);
  const setup: PendingTotpSetup = {
    userId,
    secret: generateTotpSecret(),
    createdAt: now,
    expiresAt: now + TOTP_PENDING_SETUP_TTL_MS,
  };
  pendingSetups.set(userId, setup);
  return setup;
}

export function getPendingTotpSetup(userId: string): PendingTotpSetup | null {
  const now = Date.now();
  pruneExpiredSetups(now);
  const setup = pendingSetups.get(userId);
  if (!setup) return null;
  if (setup.expiresAt <= now) {
    pendingSetups.delete(userId);
    return null;
  }
  return setup;
}

export function clearPendingTotpSetup(userId: string): void {
  pendingSetups.delete(userId);
}

export function clearTwoFactorTransientStateForUser(userId: string): void {
  pendingSetups.delete(userId);
  for (const [token, rec] of activeChallenges.entries()) {
    if (rec.userId === userId) {
      activeChallenges.delete(token);
    }
  }
}
