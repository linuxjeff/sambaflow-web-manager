import crypto from 'node:crypto';
import fs from 'node:fs';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { serverConfig } from '../config.ts';

export const BACKUP_ENVELOPE_MAGIC = Buffer.from('SGBK01', 'ascii'); // 6 bytes
export const BACKUP_ENVELOPE_VERSION = 1;
export const BACKUP_ENVELOPE_HEADER_SIZE = 44;
export const BACKUP_CRYPTO_CHUNK_SIZE = 64 * 1024; // 64 KB blocks
const GCM_TAG_LENGTH = 16;
const FRAME_HEADER_LENGTH = 5; // [isFinal (1B) | plaintextLen (4B BE)]
const DEFAULT_SCRYPT_LOG_N = 15; // N = 32768
const DEFAULT_SCRYPT_R = 8;
const DEFAULT_SCRYPT_P = 1;

export class BackupDecryptionError extends Error {
  public readonly code: 'WRONG_PASSWORD' | 'INVALID_FORMAT' | 'CORRUPTED_STREAM';

  constructor(
    message: string,
    code: 'WRONG_PASSWORD' | 'INVALID_FORMAT' | 'CORRUPTED_STREAM' = 'WRONG_PASSWORD'
  ) {
    super(message);
    this.name = 'BackupDecryptionError';
    this.code = code;
  }
}

function deriveStreamKey(
  password: string,
  salt: Buffer,
  logN: number,
  r: number,
  p: number
): Promise<Buffer> {
  const N = 2 ** logN;
  return new Promise((resolve, reject) => {
    crypto.scrypt(
      password,
      salt,
      32,
      { N, r, p, maxmem: Math.max(128 * 1024 * 1024, 128 * N * r * 2) },
      (err, derived) => {
        if (err) reject(err);
        else resolve(derived);
      }
    );
  });
}

function buildBlockNonce(noncePrefix: Buffer, blockIndex: bigint): Buffer {
  const iv = Buffer.alloc(12);
  noncePrefix.copy(iv, 0, 0, 4);
  iv.writeBigUInt64BE(blockIndex, 4);
  return iv;
}

function buildBlockAad(header: Buffer, blockIndex: bigint, frameHeader: Buffer): Buffer {
  const aad = Buffer.alloc(header.length + 8 + frameHeader.length);
  header.copy(aad, 0);
  aad.writeBigUInt64BE(blockIndex, header.length);
  frameHeader.copy(aad, header.length + 8);
  return aad;
}

export async function isEncryptedBackupFile(filePath: string): Promise<boolean> {
  const fh = await fs.promises.open(filePath, 'r');
  try {
    const probe = Buffer.alloc(BACKUP_ENVELOPE_MAGIC.length);
    const { bytesRead } = await fh.read(probe, 0, probe.length, 0);
    if (bytesRead < BACKUP_ENVELOPE_MAGIC.length) return false;
    return probe.equals(BACKUP_ENVELOPE_MAGIC);
  } finally {
    await fh.close();
  }
}

/**
 * Authenticated streaming AES-256-GCM + scrypt encryption transform (64 KB blocks).
 * Each block binds: full 44-byte envelope header + 64-bit block index + isFinal flag + exact length.
 * Blocks tampering, truncation, extension, or block reordering.
 */
export function createBackupEncryptStream(password: string): Transform {
  if (!password || password.length < 4) {
    throw new Error('A senha de criptografia do backup deve ter pelo menos 4 caracteres.');
  }

  const salt = crypto.randomBytes(16);
  const noncePrefix = crypto.randomBytes(4);
  const streamId = crypto.randomBytes(8);

  const header = Buffer.alloc(BACKUP_ENVELOPE_HEADER_SIZE);
  BACKUP_ENVELOPE_MAGIC.copy(header, 0); // 0..5
  header.writeUInt8(BACKUP_ENVELOPE_VERSION, 6);
  header.writeUInt8(0, 7); // flags
  header.writeUInt32BE(BACKUP_CRYPTO_CHUNK_SIZE, 8);
  header.writeUInt8(DEFAULT_SCRYPT_LOG_N, 12);
  header.writeUInt8(DEFAULT_SCRYPT_R, 13);
  header.writeUInt8(DEFAULT_SCRYPT_P, 14);
  header.writeUInt8(0, 15); // reserved
  salt.copy(header, 16); // 16..31
  noncePrefix.copy(header, 32); // 32..35
  streamId.copy(header, 36); // 36..43

  let keyPromise: Promise<Buffer> | null = null;
  let derivedKey: Buffer | null = null;
  let headerEmitted = false;
  let pending: Buffer = Buffer.alloc(0);
  let blockIndex = 0n;

  const ensureReady = async (stream: Transform): Promise<Buffer> => {
    if (!keyPromise) {
      keyPromise = deriveStreamKey(
        password,
        salt,
        DEFAULT_SCRYPT_LOG_N,
        DEFAULT_SCRYPT_R,
        DEFAULT_SCRYPT_P
      );
    }
    if (!derivedKey) {
      derivedKey = await keyPromise;
    }
    if (!headerEmitted) {
      headerEmitted = true;
      stream.push(header);
    }
    return derivedKey;
  };

  const encryptBlock = (key: Buffer, plaintext: Buffer, isFinal: boolean): Buffer => {
    const frameHeader = Buffer.alloc(FRAME_HEADER_LENGTH);
    frameHeader.writeUInt8(isFinal ? 1 : 0, 0);
    frameHeader.writeUInt32BE(plaintext.length, 1);

    const iv = buildBlockNonce(noncePrefix, blockIndex);
    const aad = buildBlockAad(header, blockIndex, frameHeader);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, {
      authTagLength: GCM_TAG_LENGTH,
    });
    cipher.setAAD(aad);

    const enc1 = plaintext.length > 0 ? cipher.update(plaintext) : Buffer.alloc(0);
    const enc2 = cipher.final();
    const tag = cipher.getAuthTag();
    blockIndex += 1n;

    return Buffer.concat([frameHeader, enc1, enc2, tag]);
  };

  return new Transform({
    highWaterMark: BACKUP_CRYPTO_CHUNK_SIZE,
    transform(chunk: Buffer, _enc, cb) {
      ensureReady(this)
        .then((key) => {
          pending = pending.length > 0 ? Buffer.concat([pending, chunk]) : chunk;
          // Always keep at least 1 byte buffered (unless flush) so we know which block is truly final
          while (pending.length > BACKUP_CRYPTO_CHUNK_SIZE) {
            const block = pending.subarray(0, BACKUP_CRYPTO_CHUNK_SIZE);
            pending = pending.subarray(BACKUP_CRYPTO_CHUNK_SIZE);
            this.push(encryptBlock(key, block, false));
          }
          cb();
        })
        .catch((err) => cb(err instanceof Error ? err : new Error(String(err))));
    },
    flush(cb) {
      ensureReady(this)
        .then((key) => {
          while (pending.length > BACKUP_CRYPTO_CHUNK_SIZE) {
            const block = pending.subarray(0, BACKUP_CRYPTO_CHUNK_SIZE);
            pending = pending.subarray(BACKUP_CRYPTO_CHUNK_SIZE);
            this.push(encryptBlock(key, block, false));
          }
          this.push(encryptBlock(key, pending, true));
          pending = Buffer.alloc(0);
          cb();
        })
        .catch((err) => cb(err instanceof Error ? err : new Error(String(err))));
    },
  });
}

/**
 * Authenticated streaming AES-256-GCM + scrypt decryption transform.
 */
export function createBackupDecryptStream(password: string): Transform {
  let buffer: Buffer = Buffer.alloc(0);
  let header: Buffer | null = null;
  let chunkSize = BACKUP_CRYPTO_CHUNK_SIZE;
  let noncePrefix: Buffer | null = null;
  let derivedKey: Buffer | null = null;
  let blockIndex = 0n;
  let sawFinal = false;

  const processAvailable = async (stream: Transform): Promise<void> => {
    if (!header) {
      if (buffer.length < BACKUP_ENVELOPE_HEADER_SIZE) {
        return;
      }
      header = Buffer.from(buffer.subarray(0, BACKUP_ENVELOPE_HEADER_SIZE));
      buffer = buffer.subarray(BACKUP_ENVELOPE_HEADER_SIZE);

      if (!header.subarray(0, 6).equals(BACKUP_ENVELOPE_MAGIC)) {
        throw new BackupDecryptionError(
          'Cabeçalho do arquivo criptografado inválido.',
          'INVALID_FORMAT'
        );
      }
      const version = header.readUInt8(6);
      if (version !== BACKUP_ENVELOPE_VERSION) {
        throw new BackupDecryptionError(
          `Versão de criptografia não suportada (${version}).`,
          'INVALID_FORMAT'
        );
      }
      chunkSize = header.readUInt32BE(8);
      if (chunkSize < 1024 || chunkSize > 4 * 1024 * 1024) {
        throw new BackupDecryptionError('Tamanho de bloco inválido no cabeçalho.', 'INVALID_FORMAT');
      }
      const logN = header.readUInt8(12);
      const r = header.readUInt8(13);
      const p = header.readUInt8(14);
      if (logN < 10 || logN > 18 || r < 1 || r > 32 || p < 1 || p > 8) {
        throw new BackupDecryptionError('Parâmetros scrypt inválidos no cabeçalho.', 'INVALID_FORMAT');
      }

      const salt = header.subarray(16, 32);
      noncePrefix = header.subarray(32, 36);
      derivedKey = await deriveStreamKey(password, salt, logN, r, p);
    }

    if (!derivedKey || !noncePrefix) return;

    while (buffer.length >= FRAME_HEADER_LENGTH) {
      if (sawFinal) {
        throw new BackupDecryptionError(
          'Dados extras inesperados detectados após o fim do arquivo criptografado.',
          'CORRUPTED_STREAM'
        );
      }

      const isFinalByte = buffer.readUInt8(0);
      if (isFinalByte !== 0 && isFinalByte !== 1) {
        throw new BackupDecryptionError(
          'Marcador de bloco inválido ou senha incorreta.',
          'CORRUPTED_STREAM'
        );
      }
      const plainLen = buffer.readUInt32BE(1);
      if (plainLen > chunkSize) {
        throw new BackupDecryptionError(
          'Tamanho de bloco inválido no arquivo criptografado.',
          'CORRUPTED_STREAM'
        );
      }

      const totalFrameLen = FRAME_HEADER_LENGTH + plainLen + GCM_TAG_LENGTH;
      if (buffer.length < totalFrameLen) {
        break;
      }

      const frameHeader = buffer.subarray(0, FRAME_HEADER_LENGTH);
      const ciphertext = buffer.subarray(FRAME_HEADER_LENGTH, FRAME_HEADER_LENGTH + plainLen);
      const tag = buffer.subarray(FRAME_HEADER_LENGTH + plainLen, totalFrameLen);
      buffer = buffer.subarray(totalFrameLen);

      const iv = buildBlockNonce(noncePrefix, blockIndex);
      const aad = buildBlockAad(header, blockIndex, frameHeader);
      const decipher = crypto.createDecipheriv('aes-256-gcm', derivedKey, iv, {
        authTagLength: GCM_TAG_LENGTH,
      });
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);

      let plain: Buffer;
      try {
        const dec1 = ciphertext.length > 0 ? decipher.update(ciphertext) : Buffer.alloc(0);
        const dec2 = decipher.final();
        plain = dec2.length > 0 ? Buffer.concat([dec1, dec2]) : dec1;
      } catch {
        throw new BackupDecryptionError(
          blockIndex === 0n
            ? 'Senha incorreta ou arquivo criptografado adulterado.'
            : 'Falha de autenticação AES-GCM durante a descriptografia (arquivo corrompido ou adulterado).',
          blockIndex === 0n ? 'WRONG_PASSWORD' : 'CORRUPTED_STREAM'
        );
      }

      blockIndex += 1n;
      if (isFinalByte === 1) {
        sawFinal = true;
      }
      if (plain.length > 0) {
        stream.push(plain);
      }
    }
  };

  return new Transform({
    highWaterMark: BACKUP_CRYPTO_CHUNK_SIZE,
    transform(chunk: Buffer, _enc, cb) {
      buffer = buffer.length > 0 ? Buffer.concat([buffer, chunk]) : chunk;
      processAvailable(this)
        .then(() => cb())
        .catch((err) => cb(err instanceof Error ? err : new Error(String(err))));
    },
    flush(cb) {
      processAvailable(this)
        .then(() => {
          if (!header) {
            throw new BackupDecryptionError(
              'Arquivo criptografado incompleto (cabeçalho truncado).',
              'CORRUPTED_STREAM'
            );
          }
          if (!sawFinal || buffer.length > 0) {
            throw new BackupDecryptionError(
              'Arquivo criptografado truncado ou incompleto.',
              'CORRUPTED_STREAM'
            );
          }
          cb();
        })
        .catch((err) => cb(err instanceof Error ? err : new Error(String(err))));
    },
  });
}

export async function decryptBackupFileToFile(
  encryptedPath: string,
  destZipPath: string,
  password: string
): Promise<void> {
  const rs = fs.createReadStream(encryptedPath, { highWaterMark: BACKUP_CRYPTO_CHUNK_SIZE });
  const ws = fs.createWriteStream(destZipPath, { mode: 0o600 });
  const dec = createBackupDecryptStream(password);
  try {
    await pipeline(rs, dec, ws);
  } catch (err) {
    try {
      await fs.promises.unlink(destZipPath);
    } catch {
      // Ignore cleanup errors
    }
    throw err;
  }
}

// --- At-Rest Encryption for Saved Cloud Credentials & Default Backup Password ---

const STORED_SECRET_PREFIX = 'sgenc:v1:';

function deriveAtRestKey(): Buffer {
  return crypto
    .createHash('sha256')
    .update('sambaguard-backup-secrets-v1:')
    .update(serverConfig.backupEncryptionKey)
    .digest();
}

export function encryptStoredSecret(plaintext: string): string {
  if (!plaintext) return '';
  const key = deriveAtRestKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  const enc = Buffer.concat([cipher.update(plaintext, 'utf-8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${STORED_SECRET_PREFIX}${iv.toString('hex')}:${tag.toString('hex')}:${enc.toString('hex')}`;
}

export function decryptStoredSecret(encoded: string | null | undefined): string {
  if (!encoded || !encoded.startsWith(STORED_SECRET_PREFIX)) {
    return '';
  }
  const rest = encoded.slice(STORED_SECRET_PREFIX.length);
  const parts = rest.split(':');
  if (parts.length !== 3) return '';
  try {
    const iv = Buffer.from(parts[0], 'hex');
    const tag = Buffer.from(parts[1], 'hex');
    const ciphertext = Buffer.from(parts[2], 'hex');
    const key = deriveAtRestKey();
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plain.toString('utf-8');
  } catch {
    return '';
  }
}
