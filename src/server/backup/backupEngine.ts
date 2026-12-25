import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { PassThrough, type Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type {
  AuthenticatedUser,
  BackupInspectResult,
  BackupInventory,
  BackupLocalRecord,
  BackupManifestSummary,
  BackupRestoreOsSyncSummary,
  BackupRestoreResult,
} from '../../shared/types.ts';
import { rebindSessionUser } from '../auth/session.ts';
import { serverConfig } from '../config.ts';
import { type PersistedState, stateStore, type StoredPanelUser } from '../db/store.ts';
import { mdnsService } from '../network/mdnsService.ts';
import { getEffectiveSmbShares } from '../samba/delegationManager.ts';
import { logEngine } from '../samba/logWatcher.ts';
import {
  applyOsDirectoryPermissions,
  applyOsSystemSettings,
  exportOsSambaPassdb,
  importOsSambaPassdb,
  provisionOsGroup,
  provisionOsSambaUser,
  reloadSmbdService,
  syncOsShareDirectory,
} from '../samba/osProvisioner.ts';
import { writeSmbConf } from '../samba/smbConfParser.ts';
import { getRuntimeListenerState, getTlsCertificateInfo } from '../tls/tlsManager.ts';
import {
  appendBackupHistory,
  applyLocalRetention,
  getDefaultBackupPassword,
  listLocalBackups,
  loadBackupConfig,
  loadBackupHistory,
  resolveLocalBackupPath,
  saveBackupConfig,
  type StoredBackupConfig,
} from './backupStorage.ts';
import { pushFileToRemoteDestination } from './remoteTransport.ts';
import {
  BackupDecryptionError,
  createBackupEncryptStream,
  decryptBackupFileToFile,
  decryptStoredSecret,
  encryptStoredSecret,
  isEncryptedBackupFile,
} from './streamCrypto.ts';
import {
  extractAllZipToDir,
  extractZipEntryToBuffer,
  readZipDirectory,
  StreamingZipWriter,
} from './streamingZip.ts';

const BACKUP_FORMAT_VERSION = 2;
const DOWNLOAD_TICKET_TTL_MS = 60_000; // 60 seconds
const UPLOAD_SESSION_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours
const MAX_CHUNK_BYTES = 16 * 1024 * 1024; // 16 MB

interface BackupManifestFileRecord {
  archivePath: string;
  size: number;
  sha256: string;
}

interface BackupManifest {
  formatVersion: number;
  app: string;
  createdAt: string;
  dbEngine: 'json-snapshot';
  encrypted: boolean;
  includeShareFiles: boolean;
  shareRootPath?: string;
  stateSha256: string;
  smbConfSha256: string | null;
  sambaPassdbSha256?: string | null;
  counts: BackupManifestSummary['counts'];
  files: BackupManifestFileRecord[];
}

interface PortableBackupSecrets {
  gdriveClientSecret?: string;
  gdriveRefreshToken?: string;
  gdriveServiceAccountJson?: string;
  onedriveClientSecret?: string;
  onedriveRefreshToken?: string;
  dropboxAppSecret?: string;
  dropboxRefreshToken?: string;
  dropboxAccessToken?: string;
  megaS4SecretAccessKey?: string;
  megaWebdavPassword?: string;
  s3SecretAccessKey?: string;
  webdavPassword?: string;
  httpBearerToken?: string;
  defaultPassword?: string;
}

interface ExportedBackupConfig extends StoredBackupConfig {
  portableSecrets?: PortableBackupSecrets;
}

export interface DownloadTicketRecord {
  ticket: string;
  userId: string;
  username: string;
  mode: 'stream' | 'local';
  filename: string;
  encrypt: boolean;
  password: string;
  includeShareFiles: boolean;
  localBackupId?: string;
  createdAt: number;
  expiresAt: number;
}

interface RestoreUploadSession {
  uploadId: string;
  ownerUserId: string;
  filename: string;
  totalSize: number;
  receivedBytes: number;
  dirPath: string;
  payloadPath: string;
  decryptedZipPath: string | null;
  createdAt: number;
  updatedAt: number;
}

const downloadTickets = new Map<string, DownloadTicketRecord>();
const restoreUploads = new Map<string, RestoreUploadSession>();

function formatTimestampForFilename(date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}-${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`;
}

export function buildBackupFilename(
  source: 'manual' | 'scheduled' | 'prerestore',
  encrypted: boolean
): string {
  const ts = formatTimestampForFilename();
  const suffix = source === 'manual' ? '' : `-${source}`;
  return `sambaguard-backup${suffix}-${ts}.${encrypted ? 'zip.enc' : 'zip'}`;
}

async function computeFileSha256(filePath: string): Promise<{ sha256: string; size: number }> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    let size = 0;
    const rs = fs.createReadStream(filePath, { highWaterMark: 64 * 1024 });
    rs.on('data', (chunk: Buffer | string) => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
      size += buf.length;
      hash.update(buf);
    });
    rs.on('error', reject);
    rs.on('end', () => resolve({ sha256: hash.digest('hex'), size }));
  });
}

function collectFilesRecursive(
  rootDir: string,
  relPrefix = ''
): Array<{ fullPath: string; relPath: string; size: number; mtime: Date }> {
  const results: Array<{ fullPath: string; relPath: string; size: number; mtime: Date }> = [];
  if (!fs.existsSync(rootDir)) return results;

  const walk = (dir: string, currentRel: string) => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue; // Never follow symlinks during backup
      const full = path.join(dir, entry.name);
      const nextRel = currentRel ? `${currentRel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        walk(full, nextRel);
      } else if (entry.isFile()) {
        try {
          const stat = fs.statSync(full);
          results.push({
            fullPath: full,
            relPath: relPrefix ? `${relPrefix}/${nextRel}` : nextRel,
            size: stat.size,
            mtime: stat.mtime,
          });
        } catch {
          // Skip transient disappearing files
        }
      }
    }
  };

  walk(rootDir, '');
  return results;
}

function isPathInsideRoot(targetPath: string, rootPath: string): boolean {
  const resolvedTarget = path.resolve(targetPath);
  const resolvedRoot = path.resolve(rootPath);
  return resolvedTarget === resolvedRoot || resolvedTarget.startsWith(resolvedRoot + path.sep);
}

export function getBackupInventory(): BackupInventory {
  const state = stateStore.get();
  const stateFilePath = path.join(serverConfig.dataDir, 'state.json');
  let dbSizeBytes = 0;
  try {
    dbSizeBytes = fs.statSync(stateFilePath).size;
  } catch {
    dbSizeBytes = Buffer.byteLength(JSON.stringify(state), 'utf-8');
  }

  const shareFiles = collectFilesRecursive(serverConfig.shareRootPath);
  const tlsFiles = collectFilesRecursive(serverConfig.tlsDir);
  const attachmentsSizeBytes =
    shareFiles.reduce((acc, f) => acc + f.size, 0) + tlsFiles.reduce((acc, f) => acc + f.size, 0);

  const externalSharePaths = Array.from(
    new Set(
      state.shares
        .map((s) => s.path)
        .filter((p) => Boolean(p) && !isPathInsideRoot(p, serverConfig.shareRootPath))
    )
  );

  const localBackups = listLocalBackups();
  const history = loadBackupHistory();
  const lastSuccess = history.find((h) => h.status === 'success' && h.kind !== 'restore');
  const lastBackupAt =
    lastSuccess?.finishedAt ?? (localBackups.length > 0 ? localBackups[0].createdAt : null);

  return {
    dbSizeBytes,
    attachmentsSizeBytes,
    attachmentsCount: shareFiles.length + tlsFiles.length,
    totalSizeBytes: dbSizeBytes + attachmentsSizeBytes,
    shareRootPath: serverConfig.shareRootPath,
    externalSharePaths,
    records: {
      panelUsers: state.panelUsers.length,
      profiles: state.profiles.length,
      groups: state.groups.length,
      shares: state.shares.length,
      sambaUsers: state.sambaUsers.length,
      sambaGroups: state.sambaGroups.length,
      delegatedShares: (state.delegatedShares ?? []).length,
      tlsFiles: tlsFiles.length,
    },
    lastBackupAt,
  };
}

function stripSecretsFromBackupConfig(cfg: StoredBackupConfig): StoredBackupConfig {
  const sanitized = structuredClone(cfg);
  sanitized.remote.gdrive.clientSecretEnc = '';
  sanitized.remote.gdrive.refreshTokenEnc = '';
  sanitized.remote.gdrive.serviceAccountJsonEnc = '';
  sanitized.remote.onedrive.clientSecretEnc = '';
  sanitized.remote.onedrive.refreshTokenEnc = '';
  sanitized.remote.dropbox.appSecretEnc = '';
  sanitized.remote.dropbox.refreshTokenEnc = '';
  sanitized.remote.dropbox.accessTokenEnc = '';
  sanitized.remote.mega.s4SecretAccessKeyEnc = '';
  sanitized.remote.mega.webdavPasswordEnc = '';
  sanitized.remote.s3.secretAccessKeyEnc = '';
  sanitized.remote.webdav.passwordEnc = '';
  sanitized.remote.http.bearerTokenEnc = '';
  sanitized.schedule.defaultPasswordEnc = '';
  delete (sanitized as ExportedBackupConfig).portableSecrets;
  return sanitized;
}

function prepareBackupConfigForExport(
  cfg: StoredBackupConfig,
  encrypt: boolean
): ExportedBackupConfig {
  if (!encrypt) {
    return stripSecretsFromBackupConfig(cfg);
  }
  const exported: ExportedBackupConfig = structuredClone(cfg);
  const portableSecrets: PortableBackupSecrets = {};

  const gdClientSecret = decryptStoredSecret(cfg.remote.gdrive.clientSecretEnc);
  if (gdClientSecret) portableSecrets.gdriveClientSecret = gdClientSecret;

  const gdRefreshToken = decryptStoredSecret(cfg.remote.gdrive.refreshTokenEnc);
  if (gdRefreshToken) portableSecrets.gdriveRefreshToken = gdRefreshToken;

  const gdSaJson = decryptStoredSecret(cfg.remote.gdrive.serviceAccountJsonEnc);
  if (gdSaJson) portableSecrets.gdriveServiceAccountJson = gdSaJson;

  const odClientSecret = decryptStoredSecret(cfg.remote.onedrive.clientSecretEnc);
  if (odClientSecret) portableSecrets.onedriveClientSecret = odClientSecret;

  const odRefreshToken = decryptStoredSecret(cfg.remote.onedrive.refreshTokenEnc);
  if (odRefreshToken) portableSecrets.onedriveRefreshToken = odRefreshToken;

  const dbxAppSecret = decryptStoredSecret(cfg.remote.dropbox.appSecretEnc);
  if (dbxAppSecret) portableSecrets.dropboxAppSecret = dbxAppSecret;

  const dbxRefreshToken = decryptStoredSecret(cfg.remote.dropbox.refreshTokenEnc);
  if (dbxRefreshToken) portableSecrets.dropboxRefreshToken = dbxRefreshToken;

  const dbxAccessToken = decryptStoredSecret(cfg.remote.dropbox.accessTokenEnc);
  if (dbxAccessToken) portableSecrets.dropboxAccessToken = dbxAccessToken;

  const megaS4Secret = decryptStoredSecret(cfg.remote.mega.s4SecretAccessKeyEnc);
  if (megaS4Secret) portableSecrets.megaS4SecretAccessKey = megaS4Secret;

  const megaWdPwd = decryptStoredSecret(cfg.remote.mega.webdavPasswordEnc);
  if (megaWdPwd) portableSecrets.megaWebdavPassword = megaWdPwd;

  const s3Secret = decryptStoredSecret(cfg.remote.s3.secretAccessKeyEnc);
  if (s3Secret) portableSecrets.s3SecretAccessKey = s3Secret;

  const wdPwd = decryptStoredSecret(cfg.remote.webdav.passwordEnc);
  if (wdPwd) portableSecrets.webdavPassword = wdPwd;

  const httpToken = decryptStoredSecret(cfg.remote.http.bearerTokenEnc);
  if (httpToken) portableSecrets.httpBearerToken = httpToken;

  const defPwd = decryptStoredSecret(cfg.schedule.defaultPasswordEnc);
  if (defPwd) portableSecrets.defaultPassword = defPwd;

  if (Object.keys(portableSecrets).length > 0) {
    // Protected exclusively inside the authenticated AES-256-GCM + scrypt .zip.enc envelope
    // so bare-metal restores on a freshly installed server keep cloud & schedule credentials working.
    exported.portableSecrets = portableSecrets;
  }
  return exported;
}

function migrateImportedBackupConfig(
  raw: unknown,
  fromEncryptedArchive: boolean,
  warnings: string[]
): { config: StoredBackupConfig | null; portableSecretsMigrated: boolean } {
  if (!raw || typeof raw !== 'object') {
    return { config: null, portableSecretsMigrated: false };
  }
  const parsed = raw as Partial<ExportedBackupConfig>;
  if (!parsed.remote || !parsed.schedule) {
    return { config: null, portableSecretsMigrated: false };
  }

  const base = loadBackupConfig();
  const merged: StoredBackupConfig = {
    version: 1,
    remote: {
      ...base.remote,
      ...parsed.remote,
      gdrive: { ...base.remote.gdrive, ...(parsed.remote.gdrive ?? {}) },
      onedrive: { ...base.remote.onedrive, ...(parsed.remote.onedrive ?? {}) },
      dropbox: { ...base.remote.dropbox, ...(parsed.remote.dropbox ?? {}) },
      mega: { ...base.remote.mega, ...(parsed.remote.mega ?? {}) },
      s3: { ...base.remote.s3, ...(parsed.remote.s3 ?? {}) },
      webdav: { ...base.remote.webdav, ...(parsed.remote.webdav ?? {}) },
      folder: { ...base.remote.folder, ...(parsed.remote.folder ?? {}) },
      http: { ...base.remote.http, ...(parsed.remote.http ?? {}) },
    },
    schedule: {
      ...base.schedule,
      ...parsed.schedule,
    },
  };

  // Never allow portableSecrets to remain on the persisted config object
  delete (merged as ExportedBackupConfig).portableSecrets;

  if (!fromEncryptedArchive) {
    return { config: stripSecretsFromBackupConfig(merged), portableSecretsMigrated: false };
  }

  let portableSecretsMigrated = false;
  const portable = parsed.portableSecrets;

  const reEncryptOrClear = (val: unknown): string => {
    if (typeof val === 'string' && val.length > 0) {
      portableSecretsMigrated = true;
      return encryptStoredSecret(val);
    }
    return '';
  };

  if (portable && typeof portable === 'object') {
    merged.remote.gdrive.clientSecretEnc = reEncryptOrClear(portable.gdriveClientSecret);
    merged.remote.gdrive.refreshTokenEnc = reEncryptOrClear(portable.gdriveRefreshToken);
    merged.remote.gdrive.serviceAccountJsonEnc = reEncryptOrClear(
      portable.gdriveServiceAccountJson
    );
    merged.remote.onedrive.clientSecretEnc = reEncryptOrClear(portable.onedriveClientSecret);
    merged.remote.onedrive.refreshTokenEnc = reEncryptOrClear(portable.onedriveRefreshToken);
    merged.remote.dropbox.appSecretEnc = reEncryptOrClear(portable.dropboxAppSecret);
    merged.remote.dropbox.refreshTokenEnc = reEncryptOrClear(portable.dropboxRefreshToken);
    merged.remote.dropbox.accessTokenEnc = reEncryptOrClear(portable.dropboxAccessToken);
    merged.remote.mega.s4SecretAccessKeyEnc = reEncryptOrClear(portable.megaS4SecretAccessKey);
    merged.remote.mega.webdavPasswordEnc = reEncryptOrClear(portable.megaWebdavPassword);
    merged.remote.s3.secretAccessKeyEnc = reEncryptOrClear(portable.s3SecretAccessKey);
    merged.remote.webdav.passwordEnc = reEncryptOrClear(portable.webdavPassword);
    merged.remote.http.bearerTokenEnc = reEncryptOrClear(portable.httpBearerToken);
    merged.schedule.defaultPasswordEnc = reEncryptOrClear(portable.defaultPassword);
  } else {
    // Backward compatibility with earlier encrypted backups that lacked portableSecrets
    let unreadableFound = false;
    const clearIfUnreadable = (enc: string): string => {
      if (enc && !decryptStoredSecret(enc)) {
        unreadableFound = true;
        return '';
      }
      return enc;
    };
    merged.remote.gdrive.clientSecretEnc = clearIfUnreadable(merged.remote.gdrive.clientSecretEnc);
    merged.remote.gdrive.refreshTokenEnc = clearIfUnreadable(merged.remote.gdrive.refreshTokenEnc);
    merged.remote.gdrive.serviceAccountJsonEnc = clearIfUnreadable(
      merged.remote.gdrive.serviceAccountJsonEnc
    );
    merged.remote.onedrive.clientSecretEnc = clearIfUnreadable(
      merged.remote.onedrive.clientSecretEnc
    );
    merged.remote.onedrive.refreshTokenEnc = clearIfUnreadable(
      merged.remote.onedrive.refreshTokenEnc
    );
    merged.remote.dropbox.appSecretEnc = clearIfUnreadable(merged.remote.dropbox.appSecretEnc);
    merged.remote.dropbox.refreshTokenEnc = clearIfUnreadable(
      merged.remote.dropbox.refreshTokenEnc
    );
    merged.remote.dropbox.accessTokenEnc = clearIfUnreadable(merged.remote.dropbox.accessTokenEnc);
    merged.remote.mega.s4SecretAccessKeyEnc = clearIfUnreadable(
      merged.remote.mega.s4SecretAccessKeyEnc
    );
    merged.remote.mega.webdavPasswordEnc = clearIfUnreadable(merged.remote.mega.webdavPasswordEnc);
    merged.remote.s3.secretAccessKeyEnc = clearIfUnreadable(merged.remote.s3.secretAccessKeyEnc);
    merged.remote.webdav.passwordEnc = clearIfUnreadable(merged.remote.webdav.passwordEnc);
    merged.remote.http.bearerTokenEnc = clearIfUnreadable(merged.remote.http.bearerTokenEnc);
    merged.schedule.defaultPasswordEnc = clearIfUnreadable(merged.schedule.defaultPasswordEnc);

    if (unreadableFound) {
      warnings.push(
        'Backup anterior de outro servidor sem segredos portáveis: informe novamente as senhas de nuvem/agendamento se necessário.'
      );
    }
  }

  return { config: merged, portableSecretsMigrated };
}

/**
 * Streams a consistent ZIP64 backup (optionally wrapped in authenticated AES-256-GCM + scrypt)
 * directly to a writable stream in 64 KB blocks without loading the archive into RAM.
 */
export async function streamBackupArchiveToWritable(
  targetWritable: Writable,
  options: {
    encrypt: boolean;
    password?: string;
    includeShareFiles: boolean;
  }
): Promise<{
  bytesWritten: number;
  manifest: BackupManifest;
}> {
  if (options.encrypt && (!options.password || options.password.length < 4)) {
    throw new Error('Defina uma senha de criptografia com pelo menos 4 caracteres.');
  }

  const snapDir = path.join(
    serverConfig.backupTempDir,
    `snap-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`
  );
  await fs.promises.mkdir(snapDir, { recursive: true, mode: 0o700 });

  try {
    // 1. Consistent point-in-time snapshot of state.json on disk
    const stateSnapshot = structuredClone(stateStore.get());
    const stateJsonPath = path.join(snapDir, 'state.json');
    await fs.promises.writeFile(stateJsonPath, JSON.stringify(stateSnapshot, null, 2), {
      encoding: 'utf-8',
      mode: 0o600,
    });
    const stateHashInfo = await computeFileSha256(stateJsonPath);

    // 2. Consistent snapshot of backup-config.json (portable secrets ONLY when encrypted, stripped otherwise!)
    const rawBackupCfg = loadBackupConfig();
    const exportedBackupCfg = prepareBackupConfigForExport(rawBackupCfg, options.encrypt);
    const backupCfgPath = path.join(snapDir, 'backup-config.json');
    await fs.promises.writeFile(backupCfgPath, JSON.stringify(exportedBackupCfg, null, 2), {
      encoding: 'utf-8',
      mode: 0o600,
    });

    // 2b. Export real Samba password hashes (pdbedit) ONLY into encrypted backups (never into plain .zip!)
    let sambaPassdbSnapPath: string | null = null;
    let sambaPassdbSha256: string | null = null;
    if (options.encrypt && serverConfig.mode === 'system') {
      const candidatePath = path.join(snapDir, 'samba-passdb.smbpasswd');
      const passdbRes = await exportOsSambaPassdb(candidatePath);
      if (passdbRes.exported && fs.existsSync(candidatePath)) {
        const stat = await fs.promises.stat(candidatePath);
        if (stat.size > 0) {
          sambaPassdbSnapPath = candidatePath;
          const h = await computeFileSha256(candidatePath);
          sambaPassdbSha256 = h.sha256;
        }
      }
    }

    // 3. Snapshot of smb.conf if present
    let smbConfSnapPath: string | null = null;
    let smbConfSha256: string | null = null;
    if (fs.existsSync(serverConfig.smbConfPath)) {
      smbConfSnapPath = path.join(snapDir, 'smb.conf');
      await fs.promises.copyFile(serverConfig.smbConfPath, smbConfSnapPath);
      const h = await computeFileSha256(smbConfSnapPath);
      smbConfSha256 = h.sha256;
    }

    // 4. Collect TLS files (omit private key when unencrypted so secrets never leak!)
    const allTlsFiles = collectFilesRecursive(serverConfig.tlsDir, 'tls').filter((f) => {
      if (!options.encrypt && (f.relPath.endsWith('.key') || f.relPath.includes('private'))) {
        return false;
      }
      return true;
    });

    // 5. Collect share files (streamed directly from disk)
    const shareFiles = options.includeShareFiles
      ? collectFilesRecursive(serverConfig.shareRootPath, 'shares')
      : [];

    const manifestFiles: BackupManifestFileRecord[] = [];
    for (const f of [...allTlsFiles, ...shareFiles]) {
      const h = await computeFileSha256(f.fullPath);
      manifestFiles.push({
        archivePath: f.relPath,
        size: h.size,
        sha256: h.sha256,
      });
    }

    const manifest: BackupManifest = {
      formatVersion: BACKUP_FORMAT_VERSION,
      app: 'sambaguard-web',
      createdAt: new Date().toISOString(),
      dbEngine: 'json-snapshot',
      encrypted: options.encrypt,
      includeShareFiles: options.includeShareFiles,
      shareRootPath: serverConfig.shareRootPath,
      stateSha256: stateHashInfo.sha256,
      smbConfSha256,
      sambaPassdbSha256,
      counts: {
        panelUsers: stateSnapshot.panelUsers.length,
        profiles: stateSnapshot.profiles.length,
        groups: stateSnapshot.groups.length,
        shares: stateSnapshot.shares.length,
        sambaUsers: stateSnapshot.sambaUsers.length,
        sambaGroups: stateSnapshot.sambaGroups.length,
        shareFiles: shareFiles.length,
        tlsFiles: allTlsFiles.length,
      },
      files: manifestFiles,
    };

    const manifestBuf = Buffer.from(JSON.stringify(manifest, null, 2), 'utf-8');

    // 6. Setup streaming pipeline: StreamingZipWriter -> (optional AES-256-GCM) -> targetWritable
    let bytesWritten = 0;
    const byteCounter = new PassThrough({ highWaterMark: 64 * 1024 });
    byteCounter.on('data', (chunk: Buffer) => {
      bytesWritten += chunk.length;
    });

    let zipInput: Writable;
    let pipePromise: Promise<void>;

    if (options.encrypt && options.password) {
      const zipPass = new PassThrough({ highWaterMark: 64 * 1024 });
      const encStream = createBackupEncryptStream(options.password);
      zipInput = zipPass;
      pipePromise = pipeline(zipPass, encStream, byteCounter, targetWritable);
    } else {
      const zipPass = new PassThrough({ highWaterMark: 64 * 1024 });
      zipInput = zipPass;
      pipePromise = pipeline(zipPass, byteCounter, targetWritable);
    }

    const writer = new StreamingZipWriter(zipInput);
    try {
      await writer.addBuffer('manifest.json', manifestBuf, { compress: true });
      await writer.addFile('state.json', stateJsonPath, { compress: true });
      await writer.addFile('backup-config.json', backupCfgPath, { compress: true });
      if (sambaPassdbSnapPath) {
        await writer.addFile('samba-passdb.smbpasswd', sambaPassdbSnapPath, { compress: true });
      }
      if (smbConfSnapPath) {
        await writer.addFile('smb.conf', smbConfSnapPath, { compress: true });
      }
      for (const f of allTlsFiles) {
        await writer.addFile(f.relPath, f.fullPath, { mtime: f.mtime });
      }
      for (const f of shareFiles) {
        await writer.addFile(f.relPath, f.fullPath, { mtime: f.mtime });
      }
      await writer.finalize();
      zipInput.end();
      await pipePromise;
    } catch (err) {
      zipInput.destroy(err instanceof Error ? err : new Error(String(err)));
      await pipePromise.catch(() => {});
      throw err;
    }

    return { bytesWritten, manifest };
  } finally {
    await fs.promises.rm(snapDir, { recursive: true, force: true }).catch(() => {});
  }
}

export async function createLocalBackupFile(options: {
  source: 'manual' | 'scheduled' | 'prerestore';
  encrypt: boolean;
  password?: string;
  includeShareFiles: boolean;
  triggeredBy: string;
  retentionCount?: number;
  recordHistory?: boolean;
}): Promise<{ record: BackupLocalRecord; fullPath: string; durationMs: number }> {
  const startedAt = new Date();
  fs.mkdirSync(serverConfig.backupDir, { recursive: true, mode: 0o700 });

  const filename = buildBackupFilename(options.source, options.encrypt);
  const tmpPath = path.join(
    serverConfig.backupDir,
    `.tmp-${crypto.randomBytes(6).toString('hex')}`
  );
  const finalPath = path.join(serverConfig.backupDir, filename);

  try {
    const ws = fs.createWriteStream(tmpPath, { mode: 0o600, highWaterMark: 64 * 1024 });
    const { bytesWritten } = await streamBackupArchiveToWritable(ws, {
      encrypt: options.encrypt,
      password: options.password,
      includeShareFiles: options.includeShareFiles,
    });
    await fs.promises.rename(tmpPath, finalPath);
    const stat = await fs.promises.stat(finalPath);

    if (options.retentionCount && options.retentionCount >= 1) {
      applyLocalRetention(options.retentionCount);
    }

    const finishedAt = new Date();
    const durationMs = finishedAt.getTime() - startedAt.getTime();
    const record: BackupLocalRecord = {
      id: filename,
      filename,
      sizeBytes: stat.size || bytesWritten,
      encrypted: options.encrypt,
      createdAt: finishedAt.toISOString(),
      source: options.source === 'prerestore' ? 'pre-restore' : options.source,
    };

    if (options.recordHistory !== false) {
      appendBackupHistory({
        startedAt: startedAt.toISOString(),
        finishedAt: finishedAt.toISOString(),
        durationMs,
        kind: options.source === 'scheduled' ? 'scheduled' : 'local-copy',
        destination: `Servidor local (${filename})`,
        sizeBytes: record.sizeBytes,
        encrypted: options.encrypt,
        status: 'success',
        message: `Cópia local gerada com sucesso (${filename}).`,
        triggeredBy: options.triggeredBy,
      });
    }

    return { record, fullPath: finalPath, durationMs };
  } catch (err) {
    await fs.promises.unlink(tmpPath).catch(() => {});
    if (options.recordHistory !== false) {
      const finishedAt = new Date();
      appendBackupHistory({
        startedAt: startedAt.toISOString(),
        finishedAt: finishedAt.toISOString(),
        durationMs: finishedAt.getTime() - startedAt.getTime(),
        kind: options.source === 'scheduled' ? 'scheduled' : 'local-copy',
        destination: 'Servidor local',
        sizeBytes: 0,
        encrypted: options.encrypt,
        status: 'error',
        message: err instanceof Error ? err.message : 'Falha ao gerar backup local.',
        triggeredBy: options.triggeredBy,
      });
    }
    throw err;
  }
}

export async function runRemotePushBackup(options: {
  triggeredBy: string;
  passwordOverride?: string;
  useDefaultPassword?: boolean;
  includeShareFiles?: boolean;
  existingLocalFilePath?: string;
  existingFilename?: string;
  existingEncrypted?: boolean;
}): Promise<{ destination: string; filename: string; sizeBytes: number; prunedCount: number }> {
  const cfg = loadBackupConfig();
  if (cfg.remote.type === 'none') {
    throw new Error('Configure e salve um destino remoto antes de enviar um backup.');
  }

  const startedAt = new Date();
  let tempFileToClean: string | null = null;
  let localFilePath = options.existingLocalFilePath || '';
  let filename = options.existingFilename || '';
  let encrypted = Boolean(options.existingEncrypted);

  try {
    if (!localFilePath) {
      let password = '';
      if (options.passwordOverride) {
        password = options.passwordOverride;
        encrypted = true;
      } else if (options.useDefaultPassword !== false) {
        const defPwd = getDefaultBackupPassword();
        if (defPwd) {
          password = defPwd;
          encrypted = true;
        }
      }

      filename = buildBackupFilename('manual', encrypted);
      tempFileToClean = path.join(
        serverConfig.backupTempDir,
        `push-${crypto.randomBytes(6).toString('hex')}-${filename}`
      );
      await fs.promises.mkdir(serverConfig.backupTempDir, { recursive: true, mode: 0o700 });
      const ws = fs.createWriteStream(tempFileToClean, { mode: 0o600, highWaterMark: 64 * 1024 });
      await streamBackupArchiveToWritable(ws, {
        encrypt: encrypted,
        password: password || undefined,
        includeShareFiles:
          options.includeShareFiles !== undefined
            ? options.includeShareFiles
            : cfg.remote.includeShareFiles,
      });
      localFilePath = tempFileToClean;
    }

    const stat = await fs.promises.stat(localFilePath);
    const { destination, prunedCount } = await pushFileToRemoteDestination(
      cfg.remote,
      localFilePath,
      filename
    );

    const finishedAt = new Date();
    appendBackupHistory({
      startedAt: startedAt.toISOString(),
      finishedAt: finishedAt.toISOString(),
      durationMs: finishedAt.getTime() - startedAt.getTime(),
      kind: 'remote-push',
      destination,
      sizeBytes: stat.size,
      encrypted,
      status: 'success',
      message: `Backup enviado para ${destination}${prunedCount > 0 ? ` (${prunedCount} cópia(s) antiga(s) removida(s))` : ''}.`,
      triggeredBy: options.triggeredBy,
    });

    logEngine.record({
      source: 'panel',
      level: 'audit',
      username: options.triggeredBy,
      action: 'backup.remote_pushed',
      message: `Backup "${filename}" enviado para ${destination} (${encrypted ? 'criptografado' : 'sem criptografia'}).`,
    });

    return { destination, filename, sizeBytes: stat.size, prunedCount };
  } catch (err) {
    const finishedAt = new Date();
    appendBackupHistory({
      startedAt: startedAt.toISOString(),
      finishedAt: finishedAt.toISOString(),
      durationMs: finishedAt.getTime() - startedAt.getTime(),
      kind: 'remote-push',
      destination: cfg.remote.type.toUpperCase(),
      sizeBytes: 0,
      encrypted,
      status: 'error',
      message: err instanceof Error ? err.message : 'Erro ao enviar backup para destino remoto.',
      triggeredBy: options.triggeredBy,
    });
    throw err;
  } finally {
    if (tempFileToClean) {
      await fs.promises.unlink(tempFileToClean).catch(() => {});
    }
  }
}

// --- Temporary One-Time Download Tickets (60s TTL, no session token in URL) ---

export function createDownloadTicket(params: {
  userId: string;
  username: string;
  mode: 'stream' | 'local';
  encrypt?: boolean;
  password?: string;
  useDefaultPassword?: boolean;
  includeShareFiles?: boolean;
  localBackupId?: string;
}): { ticket: string; filename: string; expiresInSeconds: number } {
  purgeExpiredTicketsAndUploads();

  let filename = '';
  let encrypt = Boolean(params.encrypt);
  let password = params.password || '';

  if (params.mode === 'local') {
    if (!params.localBackupId) {
      throw new Error('Informe o identificador da cópia local para download.');
    }
    const resolved = resolveLocalBackupPath(params.localBackupId);
    if (!fs.existsSync(resolved)) {
      throw new Error('Arquivo de backup local não encontrado.');
    }
    filename = path.basename(resolved);
    encrypt = filename.endsWith('.zip.enc');
  } else {
    if (encrypt) {
      if (params.useDefaultPassword) {
        password = getDefaultBackupPassword();
        if (!password) {
          throw new Error(
            'Nenhuma senha padrão de backup está configurada no servidor. Informe uma senha manual ou salve uma senha padrão na aba Programado.'
          );
        }
      } else if (!password || password.length < 4) {
        throw new Error('A senha de criptografia deve ter pelo menos 4 caracteres.');
      }
    }
    filename = buildBackupFilename('manual', encrypt);
  }

  const ticket = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  downloadTickets.set(ticket, {
    ticket,
    userId: params.userId,
    username: params.username,
    mode: params.mode,
    filename,
    encrypt,
    password,
    includeShareFiles: params.includeShareFiles !== false,
    localBackupId: params.localBackupId,
    createdAt: now,
    expiresAt: now + DOWNLOAD_TICKET_TTL_MS,
  });

  return {
    ticket,
    filename,
    expiresInSeconds: Math.round(DOWNLOAD_TICKET_TTL_MS / 1000),
  };
}

export function consumeDownloadTicket(ticket: string): DownloadTicketRecord | null {
  if (!ticket || !/^[a-f0-9]{64}$/.test(ticket)) return null;
  const record = downloadTickets.get(ticket);
  if (!record) return null;
  downloadTickets.delete(ticket); // Strictly single-use
  if (Date.now() > record.expiresAt) {
    return null;
  }
  return record;
}

// --- Chunked Restore Upload (16 MB chunks, auto-resume, wrong-password retry) ---

export async function initRestoreUpload(params: {
  ownerUserId: string;
  filename: string;
  totalSize: number;
}): Promise<{ uploadId: string; chunkSizeBytes: number; receivedBytes: number }> {
  purgeExpiredTicketsAndUploads();

  const filename = path.basename(String(params.filename || 'backup.zip')).slice(0, 200);
  const totalSize = Number(params.totalSize);
  if (!Number.isFinite(totalSize) || totalSize <= 0) {
    throw new Error('Tamanho do arquivo de backup inválido.');
  }

  const uploadId = crypto.randomBytes(16).toString('hex');
  const dirPath = path.join(serverConfig.backupTempDir, `upload-${uploadId}`);
  const payloadPath = path.join(dirPath, 'payload.bin');
  await fs.promises.mkdir(dirPath, { recursive: true, mode: 0o700 });
  await fs.promises.writeFile(payloadPath, Buffer.alloc(0), { mode: 0o600 });

  const now = Date.now();
  restoreUploads.set(uploadId, {
    uploadId,
    ownerUserId: params.ownerUserId,
    filename,
    totalSize,
    receivedBytes: 0,
    dirPath,
    payloadPath,
    decryptedZipPath: null,
    createdAt: now,
    updatedAt: now,
  });

  return {
    uploadId,
    chunkSizeBytes: MAX_CHUNK_BYTES,
    receivedBytes: 0,
  };
}

export async function writeRestoreChunk(params: {
  uploadId: string;
  ownerUserId: string;
  offset: number;
  data: Buffer;
}): Promise<{ receivedBytes: number; totalSize: number }> {
  const session = restoreUploads.get(params.uploadId);
  if (!session || session.ownerUserId !== params.ownerUserId) {
    throw new Error('Sessão de envio de restauração não encontrada ou expirada.');
  }
  if (!Number.isInteger(params.offset) || params.offset < 0 || params.offset > session.totalSize) {
    throw new Error('Deslocamento (offset) de bloco inválido.');
  }
  if (params.data.length === 0 || params.data.length > MAX_CHUNK_BYTES + 1024) {
    throw new Error('Tamanho de bloco inválido (máximo 16 MB por parte).');
  }
  if (params.offset + params.data.length > session.totalSize) {
    throw new Error('Bloco excede o tamanho total declarado do arquivo.');
  }

  const fh = await fs.promises.open(session.payloadPath, 'r+');
  try {
    await fh.write(params.data, 0, params.data.length, params.offset);
  } finally {
    await fh.close();
  }

  session.receivedBytes = Math.max(session.receivedBytes, params.offset + params.data.length);
  session.updatedAt = Date.now();
  // Invalidate any previously decrypted zip if file is rewritten
  if (session.decryptedZipPath) {
    await fs.promises.unlink(session.decryptedZipPath).catch(() => {});
    session.decryptedZipPath = null;
  }

  return {
    receivedBytes: session.receivedBytes,
    totalSize: session.totalSize,
  };
}

export function getRestoreUploadStatus(
  uploadId: string,
  ownerUserId: string
): { receivedBytes: number; totalSize: number } | null {
  const session = restoreUploads.get(uploadId);
  if (!session || session.ownerUserId !== ownerUserId) return null;
  return {
    receivedBytes: session.receivedBytes,
    totalSize: session.totalSize,
  };
}

export async function deleteRestoreUpload(uploadId: string, ownerUserId: string): Promise<void> {
  const session = restoreUploads.get(uploadId);
  if (!session || session.ownerUserId !== ownerUserId) return;
  restoreUploads.delete(uploadId);
  await fs.promises.rm(session.dirPath, { recursive: true, force: true }).catch(() => {});
}

// --- Integrity Validation & Structural Quick-Check ---

function validatePersistedStateQuickCheck(parsed: unknown): PersistedState {
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('O arquivo state.json não contém um objeto JSON válido.');
  }
  const st = parsed as Partial<PersistedState>;
  if (!Array.isArray(st.profiles) || st.profiles.length === 0) {
    throw new Error('Verificação de integridade falhou: perfis administrativos ausentes em state.json.');
  }
  if (!Array.isArray(st.panelUsers)) {
    throw new Error('Verificação de integridade falhou: lista de usuários inválida em state.json.');
  }
  if (!Array.isArray(st.shares)) {
    throw new Error('Verificação de integridade falhou: lista de compartilhamentos inválida.');
  }
  if (!Array.isArray(st.groups)) {
    st.groups = [];
  }
  if (!Array.isArray(st.sambaUsers)) {
    st.sambaUsers = [];
  }
  if (!Array.isArray(st.sambaGroups)) {
    st.sambaGroups = [];
  }
  if (!st.globalConfig || typeof st.globalConfig !== 'object') {
    throw new Error('Verificação de integridade falhou: configuração global Samba ausente.');
  }
  if (!st.systemSettings || typeof st.systemSettings !== 'object') {
    throw new Error('Verificação de integridade falhou: configurações do sistema ausentes.');
  }
  return st as PersistedState;
}

function validateRealFileSignature(archivePath: string, filePath: string): void {
  const lower = archivePath.toLowerCase();
  if (lower.endsWith('.crt') || lower.endsWith('.pem')) {
    const head = fs.readFileSync(filePath, 'utf-8').slice(0, 128);
    if (!head.includes('-----BEGIN CERTIFICATE-----')) {
      throw new Error(`Assinatura inválida no certificado restaurado: "${archivePath}".`);
    }
  } else if (lower.endsWith('.key')) {
    const head = fs.readFileSync(filePath, 'utf-8').slice(0, 128);
    if (!head.includes('-----BEGIN') || !head.includes('PRIVATE KEY-----')) {
      throw new Error(`Assinatura inválida na chave privada restaurada: "${archivePath}".`);
    }
  } else if (lower.endsWith('.sqlite') || lower.endsWith('.db')) {
    const fd = fs.openSync(filePath, 'r');
    try {
      const buf = Buffer.alloc(16);
      fs.readSync(fd, buf, 0, 16, 0);
      if (!buf.toString('ascii').startsWith('SQLite format 3')) {
        throw new Error(`Cabeçalho SQLite inválido em "${archivePath}".`);
      }
    } finally {
      fs.closeSync(fd);
    }
  }
}

async function inspectZipArchiveSummary(zipPath: string): Promise<BackupManifestSummary> {
  const entries = await readZipDirectory(zipPath);
  const manifestEntry = entries.find((e) => e.name === 'manifest.json');
  const stateEntry = entries.find((e) => e.name === 'state.json');

  if (!stateEntry) {
    throw new Error(
      'Arquivo ZIP incompatível: não contém state.json (banco de configurações do SambaGuard).'
    );
  }

  const stateBuf = await extractZipEntryToBuffer(zipPath, stateEntry, 32 * 1024 * 1024);
  const actualStateSha256 = crypto.createHash('sha256').update(stateBuf).digest('hex');

  let parsedState: PersistedState;
  try {
    parsedState = validatePersistedStateQuickCheck(JSON.parse(stateBuf.toString('utf-8')));
  } catch (err) {
    throw new Error(
      err instanceof Error ? err.message : 'state.json dentro do backup está corrompido.'
    );
  }

  if (manifestEntry) {
    const manifestBuf = await extractZipEntryToBuffer(zipPath, manifestEntry, 16 * 1024 * 1024);
    const manifest = JSON.parse(manifestBuf.toString('utf-8')) as BackupManifest;
    if (manifest.stateSha256 && manifest.stateSha256 !== actualStateSha256) {
      throw new Error(
        'Verificação SHA-256 do banco falhou: o arquivo state.json não confere com o manifest.json.'
      );
    }
    return {
      formatVersion: manifest.formatVersion || 1,
      app: manifest.app || 'sambaguard-web',
      createdAt: manifest.createdAt || new Date().toISOString(),
      legacy: false,
      stateSha256: actualStateSha256,
      hasSambaPassdb: Boolean(
        manifest.sambaPassdbSha256 || entries.some((e) => e.name === 'samba-passdb.smbpasswd')
      ),
      counts: manifest.counts ?? {
        panelUsers: parsedState.panelUsers.length,
        profiles: parsedState.profiles.length,
        groups: parsedState.groups.length,
        shares: parsedState.shares.length,
        sambaUsers: parsedState.sambaUsers.length,
        sambaGroups: parsedState.sambaGroups.length,
        shareFiles: entries.filter((e) => !e.isDirectory && e.name.startsWith('shares/')).length,
        tlsFiles: entries.filter((e) => !e.isDirectory && e.name.startsWith('tls/')).length,
      },
    };
  }

  // Legacy plain .zip backup (without manifest.json)
  return {
    formatVersion: 1,
    app: 'sambaguard-web',
    createdAt: parsedState.systemSettings.updatedAt || new Date().toISOString(),
    legacy: true,
    stateSha256: actualStateSha256,
    counts: {
      panelUsers: parsedState.panelUsers.length,
      profiles: parsedState.profiles.length,
      groups: parsedState.groups.length,
      shares: parsedState.shares.length,
      sambaUsers: parsedState.sambaUsers.length,
      sambaGroups: parsedState.sambaGroups.length,
      shareFiles: entries.filter((e) => !e.isDirectory && e.name.startsWith('shares/')).length,
      tlsFiles: entries.filter((e) => !e.isDirectory && e.name.startsWith('tls/')).length,
    },
  };
}

export async function inspectRestoreUpload(params: {
  uploadId: string;
  ownerUserId: string;
  password?: string;
}): Promise<BackupInspectResult> {
  const session = restoreUploads.get(params.uploadId);
  if (!session || session.ownerUserId !== params.ownerUserId) {
    throw new Error('Sessão de restauração não encontrada ou expirada. Reenvie o arquivo.');
  }

  const stat = await fs.promises.stat(session.payloadPath);
  const encrypted = await isEncryptedBackupFile(session.payloadPath);

  if (encrypted) {
    const pwd = params.password ?? '';
    if (!pwd) {
      return {
        uploadId: session.uploadId,
        filename: session.filename,
        sizeBytes: stat.size,
        encrypted: true,
        requiresPassword: true,
      };
    }

    const decPath = path.join(session.dirPath, 'decrypted.zip');
    try {
      await decryptBackupFileToFile(session.payloadPath, decPath, pwd);
      session.decryptedZipPath = decPath;
      session.updatedAt = Date.now();
    } catch (err) {
      // Keep payload.bin on disk so user can retry password immediately without re-uploading!
      const msg =
        err instanceof BackupDecryptionError
          ? err.message
          : 'Senha incorreta ou arquivo criptografado inválido.';
      return {
        uploadId: session.uploadId,
        filename: session.filename,
        sizeBytes: stat.size,
        encrypted: true,
        requiresPassword: true,
        passwordError: msg,
      };
    }
  }

  const zipToInspect = encrypted && session.decryptedZipPath ? session.decryptedZipPath : session.payloadPath;
  const manifest = await inspectZipArchiveSummary(zipToInspect);

  return {
    uploadId: session.uploadId,
    filename: session.filename,
    sizeBytes: stat.size,
    encrypted,
    requiresPassword: false,
    manifest,
  };
}

function copyFileOverwrite(src: string, dest: string, mode = 0o640): void {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const tmp = `${dest}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.copyFileSync(src, tmp);
  try {
    fs.chmodSync(tmp, mode);
  } catch {
    // Best-effort chmod
  }
  fs.renameSync(tmp, dest);
}

function ensureAdminContinuity(
  nextState: PersistedState,
  currentState: PersistedState,
  preserveCurrentUsers: boolean,
  currentUser: AuthenticatedUser,
  currentSessionTokenId?: string
): void {
  const hasSuperAdminPerm = (u: StoredPanelUser, st: PersistedState): boolean => {
    if (!u.active) return false;
    const profile = st.profiles.find((p) => p.id === u.profileId);
    if (profile?.permissions.includes('rbac:manage')) return true;
    for (const gid of u.groupIds) {
      const grp = st.groups.find((g) => g.id === gid);
      if (grp?.permissions.includes('rbac:manage')) return true;
    }
    return false;
  };

  if (preserveCurrentUsers) {
    nextState.panelUsers = structuredClone(currentState.panelUsers);
    // Ensure any profile referenced by current users exists in nextState
    for (const u of nextState.panelUsers) {
      if (!nextState.profiles.some((p) => p.id === u.profileId)) {
        const prevProfile = currentState.profiles.find((p) => p.id === u.profileId);
        if (prevProfile) {
          nextState.profiles.push(structuredClone(prevProfile));
        }
      }
      for (const gid of u.groupIds) {
        if (!nextState.groups.some((g) => g.id === gid)) {
          const prevGroup = currentState.groups.find((g) => g.id === gid);
          if (prevGroup) {
            nextState.groups.push(structuredClone(prevGroup));
          }
        }
      }
    }
  } else {
    // Ensure at least one active Super Admin exists in restored state
    const superAdminProfile =
      nextState.profiles.find((p) => p.permissions.includes('rbac:manage')) ??
      currentState.profiles.find((p) => p.permissions.includes('rbac:manage'));

    if (superAdminProfile && !nextState.profiles.some((p) => p.id === superAdminProfile.id)) {
      nextState.profiles.unshift(structuredClone(superAdminProfile));
    }

    const activeAdmins = nextState.panelUsers.filter((u) => hasSuperAdminPerm(u, nextState));
    const currentStoredUser = currentState.panelUsers.find((u) => u.id === currentUser.id);

    if (activeAdmins.length === 0) {
      if (currentStoredUser) {
        const preserved = structuredClone(currentStoredUser);
        preserved.active = true;
        if (superAdminProfile && !hasSuperAdminPerm(preserved, nextState)) {
          preserved.profileId = superAdminProfile.id;
        }
        nextState.panelUsers.unshift(preserved);
      } else if (nextState.panelUsers.length > 0 && superAdminProfile) {
        nextState.panelUsers[0].active = true;
        nextState.panelUsers[0].profileId = superAdminProfile.id;
      }
    }

    // Keep current admin's active session working after restore
    if (currentUser.id !== 'env-super-admin') {
      const sameIdUser = nextState.panelUsers.find((u) => u.id === currentUser.id && u.active);
      if (!sameIdUser) {
        const sameNameAdmin = nextState.panelUsers.find(
          (u) =>
            u.username.toLowerCase() === currentUser.username.toLowerCase() &&
            hasSuperAdminPerm(u, nextState)
        );
        if (sameNameAdmin) {
          rebindSessionUser(currentSessionTokenId, sameNameAdmin.id);
        } else if (currentStoredUser) {
          const restoredCurrent = structuredClone(currentStoredUser);
          restoredCurrent.active = true;
          if (superAdminProfile && !hasSuperAdminPerm(restoredCurrent, nextState)) {
            restoredCurrent.profileId = superAdminProfile.id;
          }
          nextState.panelUsers.push(restoredCurrent);
        } else if (activeAdmins.length > 0) {
          rebindSessionUser(currentSessionTokenId, activeAdmins[0].id);
        }
      }
    }
  }
}

export async function commitRestore(params: {
  uploadId?: string;
  localBackupId?: string;
  password?: string;
  preserveCurrentUsers: boolean;
  currentUser: AuthenticatedUser;
  currentSessionTokenId?: string;
}): Promise<BackupRestoreResult> {
  const startedAt = new Date();
  const warnings: string[] = [];

  let sourceArchivePath: string;
  let archiveLabel: string;
  let uploadSession: RestoreUploadSession | null = null;

  if (params.localBackupId) {
    sourceArchivePath = resolveLocalBackupPath(params.localBackupId);
    if (!fs.existsSync(sourceArchivePath)) {
      throw new Error('Cópia local selecionada não foi encontrada no servidor.');
    }
    archiveLabel = path.basename(sourceArchivePath);
  } else if (params.uploadId) {
    const sess = restoreUploads.get(params.uploadId);
    if (!sess || sess.ownerUserId !== params.currentUser.id) {
      throw new Error('Sessão de envio de restauração não encontrada ou expirada.');
    }
    uploadSession = sess;
    sourceArchivePath = sess.payloadPath;
    archiveLabel = sess.filename;
  } else {
    throw new Error('Informe um arquivo enviado ou uma cópia local para restaurar.');
  }

  const encrypted = await isEncryptedBackupFile(sourceArchivePath);
  const stagingDir = path.join(
    serverConfig.backupTempDir,
    `staging-${Date.now()}-${crypto.randomBytes(5).toString('hex')}`
  );
  await fs.promises.mkdir(stagingDir, { recursive: true, mode: 0o700 });

  let zipToExtract = sourceArchivePath;
  const archiveSize = (await fs.promises.stat(sourceArchivePath)).size;

  try {
    // 1. Decrypt if needed (reuse already decrypted zip if available for upload session)
    if (encrypted) {
      if (uploadSession?.decryptedZipPath && fs.existsSync(uploadSession.decryptedZipPath)) {
        zipToExtract = uploadSession.decryptedZipPath;
      } else {
        const pwd = params.password || getDefaultBackupPassword();
        if (!pwd) {
          throw new BackupDecryptionError(
            'Este backup é criptografado. Informe a senha para descriptografar.',
            'WRONG_PASSWORD'
          );
        }
        const decZip = path.join(stagingDir, 'decrypted.zip');
        await decryptBackupFileToFile(sourceArchivePath, decZip, pwd);
        zipToExtract = decZip;
      }
    }

    // 2. Streaming extraction into isolated staging directory (CRC32 + zip-slip verified)
    const extractDir = path.join(stagingDir, 'extracted');
    await extractAllZipToDir(zipToExtract, extractDir);

    // 3. Validate manifest.json + state.json SHA-256 + structural quick-check + real signatures
    const stagedStatePath = path.join(extractDir, 'state.json');
    if (!fs.existsSync(stagedStatePath)) {
      throw new Error('Backup inválido: state.json não encontrado no arquivo.');
    }

    const stateHashInfo = await computeFileSha256(stagedStatePath);
    const rawStateText = await fs.promises.readFile(stagedStatePath, 'utf-8');
    const parsedState = validatePersistedStateQuickCheck(JSON.parse(rawStateText));

    const stagedManifestPath = path.join(extractDir, 'manifest.json');
    let manifest: BackupManifest | null = null;
    if (fs.existsSync(stagedManifestPath)) {
      manifest = JSON.parse(
        await fs.promises.readFile(stagedManifestPath, 'utf-8')
      ) as BackupManifest;
      if (manifest.stateSha256 && manifest.stateSha256 !== stateHashInfo.sha256) {
        throw new Error('Falha de integridade: SHA-256 do state.json não confere com o manifesto.');
      }

      // Verify SHA-256 & real signatures of every extracted attachment/file
      for (const fileRec of manifest.files ?? []) {
        const stagedFile = path.resolve(extractDir, fileRec.archivePath);
        if (!stagedFile.startsWith(extractDir + path.sep) || !fs.existsSync(stagedFile)) {
          throw new Error(`Arquivo ausente ou caminho inválido no backup: "${fileRec.archivePath}".`);
        }
        const h = await computeFileSha256(stagedFile);
        if (h.sha256 !== fileRec.sha256) {
          throw new Error(
            `Falha de integridade SHA-256 no anexo "${fileRec.archivePath}". Restauração abortada.`
          );
        }
        validateRealFileSignature(fileRec.archivePath, stagedFile);
      }

      // Verify optional Samba passdb integrity when present in an encrypted backup
      const stagedPassdbPath = path.join(extractDir, 'samba-passdb.smbpasswd');
      if (manifest.sambaPassdbSha256) {
        if (!fs.existsSync(stagedPassdbPath)) {
          throw new Error(
            'Arquivo de senhas Samba (samba-passdb.smbpasswd) ausente apesar de constar no manifesto.'
          );
        }
        const passdbHash = await computeFileSha256(stagedPassdbPath);
        if (passdbHash.sha256 !== manifest.sambaPassdbSha256) {
          throw new Error(
            'Falha de integridade SHA-256 no banco de senhas Samba. Restauração abortada.'
          );
        }
      }
    }

    // 4. Prepare rollback snapshot before atomic swap
    const previousState = structuredClone(stateStore.get());
    const previousSmbConf = fs.existsSync(serverConfig.smbConfPath)
      ? await fs.promises.readFile(serverConfig.smbConfPath, 'utf-8')
      : null;
    const rollbackTlsDir = path.join(stagingDir, 'rollback-tls');
    if (fs.existsSync(serverConfig.tlsDir)) {
      await fs.promises.cp(serverConfig.tlsDir, rollbackTlsDir, { recursive: true });
    }

    // 5. Apply user preservation & admin continuity rules
    ensureAdminContinuity(
      parsedState,
      previousState,
      params.preserveCurrentUsers,
      params.currentUser,
      params.currentSessionTokenId
    );

    // 5b. Remap share paths & directoryMeta keys if restoring onto a server with a different shareRootPath
    let remappedShareRoot = false;
    if (
      manifest?.shareRootPath &&
      path.resolve(manifest.shareRootPath) !== path.resolve(serverConfig.shareRootPath)
    ) {
      const oldRoot = path.resolve(manifest.shareRootPath);
      const newRoot = path.resolve(serverConfig.shareRootPath);
      for (const share of parsedState.shares) {
        if (share.path && isPathInsideRoot(share.path, oldRoot)) {
          const rel = path.relative(oldRoot, path.resolve(share.path));
          share.path = rel ? path.join(newRoot, rel) : newRoot;
          remappedShareRoot = true;
        }
      }
      if (parsedState.directoryMeta && typeof parsedState.directoryMeta === 'object') {
        const nextMeta: PersistedState['directoryMeta'] = {};
        for (const [k, v] of Object.entries(parsedState.directoryMeta)) {
          if (isPathInsideRoot(k, oldRoot)) {
            const rel = path.relative(oldRoot, path.resolve(k));
            nextMeta[rel ? path.join(newRoot, rel) : newRoot] = v;
          } else {
            nextMeta[k] = v;
          }
        }
        parsedState.directoryMeta = nextMeta;
      }
    }

    // 6. Atomic swap with automatic rollback on any failure
    let restoredShareFiles = 0;
    let restoredTlsFiles = 0;
    let portableSecretsMigrated = false;

    try {
      stateStore.replaceState(parsedState);

      // Restore smb.conf or regenerate from restored state (regenerate if shareRootPath changed)
      const stagedSmbConf = path.join(extractDir, 'smb.conf');
      if (!remappedShareRoot && fs.existsSync(stagedSmbConf)) {
        try {
          copyFileOverwrite(stagedSmbConf, serverConfig.smbConfPath, 0o644);
        } catch {
          warnings.push(
            'Não foi possível gravar o arquivo smb.conf diretamente no sistema; sincronize nas configurações Samba.'
          );
        }
      } else {
        try {
          writeSmbConf(parsedState.globalConfig, getEffectiveSmbShares(parsedState));
        } catch {
          // Best-effort
        }
      }

      // Restore TLS files if present in backup
      const stagedTlsDir = path.join(extractDir, 'tls');
      if (fs.existsSync(stagedTlsDir)) {
        const tlsFiles = collectFilesRecursive(stagedTlsDir);
        const tlsBase = path.resolve(serverConfig.tlsDir);
        await fs.promises.mkdir(tlsBase, { recursive: true, mode: 0o700 });
        for (const f of tlsFiles) {
          const dest = path.resolve(tlsBase, f.relPath);
          if (!dest.startsWith(tlsBase + path.sep)) {
            throw new Error(`Caminho TLS inseguro bloqueado: ${f.relPath}`);
          }
          copyFileOverwrite(f.fullPath, dest, f.relPath.endsWith('.key') ? 0o600 : 0o644);
          restoredTlsFiles += 1;
        }
      }

      // Restore share files if present in backup
      const stagedSharesDir = path.join(extractDir, 'shares');
      if (fs.existsSync(stagedSharesDir)) {
        const shareFiles = collectFilesRecursive(stagedSharesDir);
        const sharesBase = path.resolve(serverConfig.shareRootPath);
        await fs.promises.mkdir(sharesBase, { recursive: true, mode: 0o755 });
        for (const f of shareFiles) {
          const dest = path.resolve(sharesBase, f.relPath);
          if (!dest.startsWith(sharesBase + path.sep)) {
            throw new Error(`Caminho de compartilhamento inseguro bloqueado: ${f.relPath}`);
          }
          copyFileOverwrite(f.fullPath, dest, 0o640);
          restoredShareFiles += 1;
        }
      }

      // Restore backup-config.json with automatic key re-encryption for portable secrets when encrypted
      const stagedBackupCfg = path.join(extractDir, 'backup-config.json');
      if (encrypted && fs.existsSync(stagedBackupCfg)) {
        try {
          const rawCfg = JSON.parse(await fs.promises.readFile(stagedBackupCfg, 'utf-8'));
          const migrated = migrateImportedBackupConfig(rawCfg, true, warnings);
          if (migrated.config) {
            saveBackupConfig(migrated.config);
            portableSecretsMigrated = migrated.portableSecretsMigrated;
          }
        } catch {
          warnings.push('Configurações de nuvem/agendamento do backup ignoradas (formato antigo).');
        }
      }
    } catch (swapErr) {
      // Automatic rollback!
      try {
        stateStore.replaceState(previousState);
        if (previousSmbConf !== null) {
          const tmpSmb = `${serverConfig.smbConfPath}.${process.pid}.rollback.tmp`;
          fs.writeFileSync(tmpSmb, previousSmbConf, { encoding: 'utf-8', mode: 0o644 });
          fs.renameSync(tmpSmb, serverConfig.smbConfPath);
        } else {
          writeSmbConf(previousState.globalConfig, getEffectiveSmbShares(previousState));
        }
        if (fs.existsSync(rollbackTlsDir)) {
          await fs.promises.cp(rollbackTlsDir, serverConfig.tlsDir, {
            recursive: true,
            force: true,
          });
        }
      } catch {
        // Best-effort rollback
      }
      throw new Error(
        `Falha durante a troca atômica da restauração (reversão automática aplicada): ${
          swapErr instanceof Error ? swapErr.message : String(swapErr)
        }`
      );
    }

    // 7. Full Bare-Metal Linux/Samba OS & System Synchronization after atomic swap
    const finalState = stateStore.get();
    const actor = params.currentUser.username;
    let groupsSynced = 0;
    let usersSynced = 0;
    let sambaPassdbRestored = false;
    let sharesSynced = 0;
    let directoryPermissionsSynced = 0;
    let systemSettingsApplied = false;
    let smbdReloaded = false;

    // 7a. Recreate Linux groups
    for (const grp of finalState.sambaGroups) {
      const res = await provisionOsGroup(grp.name, actor);
      if (res.ok) {
        groupsSynced += 1;
      } else if (res.warning) {
        warnings.push(res.warning);
      }
    }

    // 7b. Recreate Linux accounts & group memberships before importing Samba password hashes
    for (const u of finalState.sambaUsers) {
      const res = await provisionOsSambaUser({
        username: u.username,
        enabled: u.enabled,
        groups: u.groups.length > 0 ? u.groups : [u.primaryGroup || 'sambashare'],
        actor,
      });
      if (res.ok) {
        usersSynced += 1;
      } else if (res.warning) {
        warnings.push(res.warning);
      }
    }

    // 7c. Import real SMB password hashes (pdbedit) ONLY from encrypted backups
    const stagedPassdbFile = path.join(extractDir, 'samba-passdb.smbpasswd');
    if (encrypted && fs.existsSync(stagedPassdbFile)) {
      if (serverConfig.mode === 'system') {
        const passRes = await importOsSambaPassdb(stagedPassdbFile, actor);
        if (passRes.imported) {
          sambaPassdbRestored = true;
        } else if (passRes.warning) {
          warnings.push(passRes.warning);
        }
      }
    } else if (!encrypted && finalState.sambaUsers.length > 0 && serverConfig.mode === 'system') {
      warnings.push(
        'Backup sem criptografia não inclui o banco de senhas SMB; redefina a senha dos usuários Samba restaurados se este for um servidor novo.'
      );
    }

    // 7d. Sync share directories & ACLs (flag external mount paths cleanly)
    const externalSharePaths: string[] = [];
    for (const share of finalState.shares) {
      if (isPathInsideRoot(share.path, serverConfig.shareRootPath)) {
        const res = await syncOsShareDirectory(share, actor);
        if (res.ok) {
          sharesSynced += 1;
        } else if (res.warning) {
          warnings.push(res.warning);
        }
      } else {
        externalSharePaths.push(share.path);
      }
    }
    if (externalSharePaths.length > 0) {
      warnings.push(
        `Compartilhamento(s) em caminho externo (${externalSharePaths.join(', ')}): a configuração foi restaurada, certifique-se de montar o disco/volume correspondente nesse caminho.`
      );
    }

    // 7e. Re-apply saved POSIX directory metadata for existing folders under shareRootPath
    for (const [dirPath, meta] of Object.entries(finalState.directoryMeta ?? {})) {
      if (isPathInsideRoot(dirPath, serverConfig.shareRootPath) && fs.existsSync(dirPath)) {
        const res = await applyOsDirectoryPermissions(
          dirPath,
          meta.modeOctal,
          meta.owner,
          meta.group,
          actor
        );
        if (res.ok) {
          directoryPermissionsSynced += 1;
        }
      }
    }

    // 7f. Sync OS system settings (mDNS, /etc/hosts, Avahi XML, ports, UFW, sambaguard.env)
    const tlsInfo = getTlsCertificateInfo(finalState.systemSettings.tls);
    const sysRes = await applyOsSystemSettings(
      finalState.systemSettings.mdnsName,
      finalState.systemSettings.webPort,
      finalState.systemSettings.httpsPort,
      tlsInfo.enabled,
      actor
    );
    systemSettingsApplied = sysRes.ok;
    if (sysRes.warning) {
      warnings.push(sysRes.warning);
    }

    try {
      await mdnsService.reconfigure({
        hostname: `${finalState.systemSettings.mdnsName}.local`,
      });
    } catch {
      // Best-effort mDNS reconfigure
    }

    // 7g. Reload Samba daemon so restored shares and SMB accounts become live immediately
    const reloadRes = await reloadSmbdService(actor);
    smbdReloaded = reloadRes.ok;
    if (reloadRes.warning) {
      warnings.push(reloadRes.warning);
    }

    // 7h. Check if panel restart is recommended to activate restored HTTPS/port listener
    const runtime = getRuntimeListenerState();
    const targetProtocol: 'http' | 'https' = tlsInfo.enabled ? 'https' : 'http';
    const targetPort = tlsInfo.enabled
      ? finalState.systemSettings.httpsPort
      : finalState.systemSettings.webPort;
    const restartRecommended = runtime.protocol !== targetProtocol || runtime.port !== targetPort;

    if (restartRecommended) {
      warnings.push(
        `As configurações restauradas definem o painel em ${targetProtocol.toUpperCase()} na porta ${targetPort} (atual: ${runtime.protocol.toUpperCase()} na porta ${runtime.port}). Reinicie o serviço do painel para aplicar.`
      );
    }

    // Cleanup upload session on successful restore
    if (uploadSession) {
      restoreUploads.delete(uploadSession.uploadId);
      await fs.promises.rm(uploadSession.dirPath, { recursive: true, force: true }).catch(() => {});
    }

    const finishedAt = new Date();
    const restoredCounts = {
      panelUsers: finalState.panelUsers.length,
      profiles: finalState.profiles.length,
      groups: finalState.groups.length,
      shares: finalState.shares.length,
      sambaUsers: finalState.sambaUsers.length,
      sambaGroups: finalState.sambaGroups.length,
      shareFiles: restoredShareFiles,
      tlsFiles: restoredTlsFiles,
    };

    const osSync: BackupRestoreOsSyncSummary = {
      mode: serverConfig.mode,
      groupsSynced,
      usersSynced,
      sambaPassdbRestored,
      sharesSynced,
      directoryPermissionsSynced,
      systemSettingsApplied,
      smbdReloaded,
      portableSecretsMigrated,
      restartRecommended,
      targetProtocol,
      targetPort,
    };

    appendBackupHistory({
      startedAt: startedAt.toISOString(),
      finishedAt: finishedAt.toISOString(),
      durationMs: finishedAt.getTime() - startedAt.getTime(),
      kind: 'restore',
      destination: archiveLabel,
      sizeBytes: archiveSize,
      encrypted,
      status: 'success',
      message: `Restauração concluída (${restoredCounts.shares} compartilhamentos, ${restoredCounts.shareFiles} arquivos, ${params.preserveCurrentUsers ? 'usuários atuais mantidos' : 'usuários restaurados'}${sambaPassdbRestored ? ', senhas SMB restauradas' : ''}${portableSecretsMigrated ? ', credenciais de nuvem migradas' : ''}).`,
      triggeredBy: params.currentUser.username,
    });

    logEngine.record({
      source: 'panel',
      level: 'audit',
      username: params.currentUser.username,
      action: 'backup.restored',
      message: `Sistema restaurado a partir de "${archiveLabel}" (${params.preserveCurrentUsers ? 'usuários atuais preservados' : 'usuários do backup restaurados'}; Samba/OS sincronizado).`,
    });

    return {
      ok: true,
      preservedCurrentUsers: params.preserveCurrentUsers,
      restoredCounts,
      osSync,
      warnings,
    };
  } catch (err) {
    const finishedAt = new Date();
    appendBackupHistory({
      startedAt: startedAt.toISOString(),
      finishedAt: finishedAt.toISOString(),
      durationMs: finishedAt.getTime() - startedAt.getTime(),
      kind: 'restore',
      destination: archiveLabel,
      sizeBytes: archiveSize,
      encrypted,
      status: 'error',
      message: err instanceof Error ? err.message : 'Falha na restauração do backup.',
      triggeredBy: params.currentUser.username,
    });
    throw err;
  } finally {
    await fs.promises.rm(stagingDir, { recursive: true, force: true }).catch(() => {});
  }
}

export function purgeExpiredTicketsAndUploads(): void {
  const now = Date.now();
  for (const [key, ticket] of downloadTickets.entries()) {
    if (now > ticket.expiresAt) {
      downloadTickets.delete(key);
    }
  }
  for (const [id, sess] of restoreUploads.entries()) {
    if (now - sess.updatedAt > UPLOAD_SESSION_TTL_MS) {
      restoreUploads.delete(id);
      void fs.promises.rm(sess.dirPath, { recursive: true, force: true }).catch(() => {});
    }
  }
}
