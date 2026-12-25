import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  BackupHistoryEntry,
  BackupLocalRecord,
  BackupRemoteConfigPublic,
  BackupRemoteType,
  BackupScheduleConfigPublic,
  BackupScheduleFrequency,
} from '../../shared/types.ts';
import { serverConfig } from '../config.ts';
import { decryptStoredSecret, encryptStoredSecret } from './streamCrypto.ts';

export interface StoredRemoteConfig {
  type: BackupRemoteType;
  retentionCount: number;
  includeShareFiles: boolean;
  gdrive: {
    authMode: 'oauth' | 'service_account';
    clientId: string;
    clientSecretEnc: string;
    refreshTokenEnc: string;
    serviceAccountJsonEnc: string;
    folderId: string;
    sharedDriveId: string;
  };
  onedrive: {
    tenantId: string;
    clientId: string;
    clientSecretEnc: string;
    refreshTokenEnc: string;
    folderPath: string;
    driveId: string;
  };
  dropbox: {
    appKey: string;
    appSecretEnc: string;
    refreshTokenEnc: string;
    accessTokenEnc: string;
    folderPath: string;
  };
  mega: {
    mode: 's4' | 'webdav';
    s4Region: string;
    s4Endpoint: string;
    s4Bucket: string;
    s4Prefix: string;
    s4AccessKeyId: string;
    s4SecretAccessKeyEnc: string;
    webdavUrl: string;
    webdavUsername: string;
    webdavPasswordEnc: string;
  };
  s3: {
    endpoint: string;
    region: string;
    bucket: string;
    prefix: string;
    accessKeyId: string;
    secretAccessKeyEnc: string;
    forcePathStyle: boolean;
  };
  webdav: {
    url: string;
    username: string;
    passwordEnc: string;
  };
  folder: {
    path: string;
  };
  http: {
    url: string;
    method: 'PUT' | 'POST';
    bearerTokenEnc: string;
  };
  updatedAt: string | null;
}

export interface StoredScheduleConfig {
  enabled: boolean;
  frequency: BackupScheduleFrequency;
  timeOfDay: string; // "HH:MM"
  daysOfWeek: number[]; // 0..6
  intervalHours: number; // 1..168
  localRetentionCount: number; // 1..100
  includeShareFiles: boolean;
  pushToRemote: boolean;
  defaultPasswordEnc: string;
  lastRunAt: string | null;
  updatedAt: string | null;
}

export interface StoredBackupConfig {
  version: number;
  remote: StoredRemoteConfig;
  schedule: StoredScheduleConfig;
}

const MAX_HISTORY_ENTRIES = 100;
const SAFE_BACKUP_FILENAME_RE = /^[a-zA-Z0-9._-]+\.(zip|zip\.enc)$/;

function createDefaultBackupConfig(): StoredBackupConfig {
  return {
    version: 1,
    remote: {
      type: 'none',
      retentionCount: 7,
      includeShareFiles: true,
      gdrive: {
        authMode: 'oauth',
        clientId: '',
        clientSecretEnc: '',
        refreshTokenEnc: '',
        serviceAccountJsonEnc: '',
        folderId: '',
        sharedDriveId: '',
      },
      onedrive: {
        tenantId: 'common',
        clientId: '',
        clientSecretEnc: '',
        refreshTokenEnc: '',
        folderPath: '/SambaGuardBackups',
        driveId: '',
      },
      dropbox: {
        appKey: '',
        appSecretEnc: '',
        refreshTokenEnc: '',
        accessTokenEnc: '',
        folderPath: '/SambaGuardBackups',
      },
      mega: {
        mode: 's4',
        s4Region: 'eu-central-1',
        s4Endpoint: '',
        s4Bucket: '',
        s4Prefix: 'sambaguard-backups/',
        s4AccessKeyId: '',
        s4SecretAccessKeyEnc: '',
        webdavUrl: '',
        webdavUsername: '',
        webdavPasswordEnc: '',
      },
      s3: {
        endpoint: '',
        region: 'us-east-1',
        bucket: '',
        prefix: 'sambaguard-backups/',
        accessKeyId: '',
        secretAccessKeyEnc: '',
        forcePathStyle: true,
      },
      webdav: {
        url: '',
        username: '',
        passwordEnc: '',
      },
      folder: {
        path: '',
      },
      http: {
        url: '',
        method: 'PUT',
        bearerTokenEnc: '',
      },
      updatedAt: null,
    },
    schedule: {
      enabled: false,
      frequency: 'daily',
      timeOfDay: '02:00',
      daysOfWeek: [0, 3],
      intervalHours: 24,
      localRetentionCount: 7,
      includeShareFiles: true,
      pushToRemote: false,
      defaultPasswordEnc: '',
      lastRunAt: null,
      updatedAt: null,
    },
  };
}

function getConfigPath(): string {
  return path.join(serverConfig.dataDir, 'backup-config.json');
}

function getHistoryPath(): string {
  return path.join(serverConfig.dataDir, 'backup-history.json');
}

function writeJsonAtomic(filePath: string, data: unknown): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o750 });
  const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { encoding: 'utf-8', mode: 0o600 });
  fs.renameSync(tmp, filePath);
}

export function loadBackupConfig(): StoredBackupConfig {
  const defaults = createDefaultBackupConfig();
  const cfgPath = getConfigPath();
  if (!fs.existsSync(cfgPath)) {
    return defaults;
  }
  try {
    const raw = fs.readFileSync(cfgPath, 'utf-8');
    const parsed = JSON.parse(raw) as Partial<StoredBackupConfig>;
    return {
      version: 1,
      remote: {
        ...defaults.remote,
        ...(parsed.remote ?? {}),
        gdrive: { ...defaults.remote.gdrive, ...(parsed.remote?.gdrive ?? {}) },
        onedrive: { ...defaults.remote.onedrive, ...(parsed.remote?.onedrive ?? {}) },
        dropbox: { ...defaults.remote.dropbox, ...(parsed.remote?.dropbox ?? {}) },
        mega: { ...defaults.remote.mega, ...(parsed.remote?.mega ?? {}) },
        s3: { ...defaults.remote.s3, ...(parsed.remote?.s3 ?? {}) },
        webdav: { ...defaults.remote.webdav, ...(parsed.remote?.webdav ?? {}) },
        folder: { ...defaults.remote.folder, ...(parsed.remote?.folder ?? {}) },
        http: { ...defaults.remote.http, ...(parsed.remote?.http ?? {}) },
      },
      schedule: {
        ...defaults.schedule,
        ...(parsed.schedule ?? {}),
      },
    };
  } catch {
    return defaults;
  }
}

export function saveBackupConfig(cfg: StoredBackupConfig): StoredBackupConfig {
  writeJsonAtomic(getConfigPath(), cfg);
  return cfg;
}

export function updateBackupConfig(
  mutator: (draft: StoredBackupConfig) => void
): StoredBackupConfig {
  const current = loadBackupConfig();
  const draft = structuredClone(current);
  mutator(draft);
  return saveBackupConfig(draft);
}

export function getDefaultBackupPassword(): string {
  const cfg = loadBackupConfig();
  return decryptStoredSecret(cfg.schedule.defaultPasswordEnc);
}

export function setDefaultBackupPassword(rawPassword: string | null): void {
  updateBackupConfig((draft) => {
    draft.schedule.defaultPasswordEnc = rawPassword ? encryptStoredSecret(rawPassword) : '';
    draft.schedule.updatedAt = new Date().toISOString();
  });
}

export function computeNextScheduleRunAt(
  schedule: StoredScheduleConfig,
  nowDate = new Date()
): string | null {
  if (!schedule.enabled) return null;

  if (schedule.frequency === 'interval') {
    const hours = Math.max(1, Math.min(168, Math.floor(schedule.intervalHours || 24)));
    const intervalMs = hours * 60 * 60 * 1000;
    const baseMs = schedule.lastRunAt ? Date.parse(schedule.lastRunAt) : NaN;
    if (!Number.isNaN(baseMs)) {
      const target = baseMs + intervalMs;
      return new Date(Math.max(target, nowDate.getTime() + 60_000)).toISOString();
    }
    return new Date(nowDate.getTime() + intervalMs).toISOString();
  }

  const [hhStr, mmStr] = (schedule.timeOfDay || '02:00').split(':');
  const hh = Math.max(0, Math.min(23, Number(hhStr) || 0));
  const mm = Math.max(0, Math.min(59, Number(mmStr) || 0));

  const candidate = new Date(nowDate.getTime());
  candidate.setSeconds(0, 0);
  candidate.setHours(hh, mm, 0, 0);

  if (schedule.frequency === 'daily') {
    if (candidate.getTime() <= nowDate.getTime()) {
      candidate.setDate(candidate.getDate() + 1);
    }
    return candidate.toISOString();
  }

  // Weekly
  const validDays =
    Array.isArray(schedule.daysOfWeek) && schedule.daysOfWeek.length > 0
      ? Array.from(new Set(schedule.daysOfWeek.filter((d) => Number.isInteger(d) && d >= 0 && d <= 6)))
      : [0];
  for (let offset = 0; offset <= 7; offset++) {
    const probe = new Date(candidate.getTime());
    probe.setDate(candidate.getDate() + offset);
    if (validDays.includes(probe.getDay()) && probe.getTime() > nowDate.getTime()) {
      return probe.toISOString();
    }
  }
  candidate.setDate(candidate.getDate() + 7);
  return candidate.toISOString();
}

export function toPublicRemoteConfig(remote: StoredRemoteConfig): BackupRemoteConfigPublic {
  return {
    type: remote.type,
    retentionCount: remote.retentionCount,
    includeShareFiles: remote.includeShareFiles,
    gdrive: {
      authMode: remote.gdrive.authMode === 'service_account' ? 'service_account' : 'oauth',
      clientId: remote.gdrive.clientId,
      hasClientSecret: Boolean(remote.gdrive.clientSecretEnc),
      hasRefreshToken: Boolean(remote.gdrive.refreshTokenEnc),
      hasServiceAccountJson: Boolean(remote.gdrive.serviceAccountJsonEnc),
      folderId: remote.gdrive.folderId,
      sharedDriveId: remote.gdrive.sharedDriveId,
    },
    onedrive: {
      tenantId: remote.onedrive.tenantId || 'common',
      clientId: remote.onedrive.clientId,
      hasClientSecret: Boolean(remote.onedrive.clientSecretEnc),
      hasRefreshToken: Boolean(remote.onedrive.refreshTokenEnc),
      folderPath: remote.onedrive.folderPath || '/SambaGuardBackups',
      driveId: remote.onedrive.driveId,
    },
    dropbox: {
      appKey: remote.dropbox.appKey,
      hasAppSecret: Boolean(remote.dropbox.appSecretEnc),
      hasRefreshToken: Boolean(remote.dropbox.refreshTokenEnc),
      hasAccessToken: Boolean(remote.dropbox.accessTokenEnc),
      folderPath: remote.dropbox.folderPath || '/SambaGuardBackups',
    },
    mega: {
      mode: remote.mega.mode === 'webdav' ? 'webdav' : 's4',
      s4Region: remote.mega.s4Region || 'eu-central-1',
      s4Endpoint: remote.mega.s4Endpoint,
      s4Bucket: remote.mega.s4Bucket,
      s4Prefix: remote.mega.s4Prefix,
      s4AccessKeyId: remote.mega.s4AccessKeyId,
      hasS4SecretAccessKey: Boolean(remote.mega.s4SecretAccessKeyEnc),
      webdavUrl: remote.mega.webdavUrl,
      webdavUsername: remote.mega.webdavUsername,
      hasWebdavPassword: Boolean(remote.mega.webdavPasswordEnc),
    },
    s3: {
      endpoint: remote.s3.endpoint,
      region: remote.s3.region,
      bucket: remote.s3.bucket,
      prefix: remote.s3.prefix,
      accessKeyId: remote.s3.accessKeyId,
      hasSecretAccessKey: Boolean(remote.s3.secretAccessKeyEnc),
      forcePathStyle: remote.s3.forcePathStyle,
    },
    webdav: {
      url: remote.webdav.url,
      username: remote.webdav.username,
      hasPassword: Boolean(remote.webdav.passwordEnc),
    },
    folder: {
      path: remote.folder.path,
    },
    http: {
      url: remote.http.url,
      method: remote.http.method,
      hasBearerToken: Boolean(remote.http.bearerTokenEnc),
    },
    updatedAt: remote.updatedAt,
  };
}

export function toPublicScheduleConfig(schedule: StoredScheduleConfig): BackupScheduleConfigPublic {
  return {
    enabled: schedule.enabled,
    frequency: schedule.frequency,
    timeOfDay: schedule.timeOfDay,
    daysOfWeek: schedule.daysOfWeek,
    intervalHours: schedule.intervalHours,
    localRetentionCount: schedule.localRetentionCount,
    includeShareFiles: schedule.includeShareFiles,
    pushToRemote: schedule.pushToRemote,
    hasDefaultPassword: Boolean(schedule.defaultPasswordEnc),
    lastRunAt: schedule.lastRunAt,
    nextRunAt: computeNextScheduleRunAt(schedule),
    updatedAt: schedule.updatedAt,
  };
}

export function loadBackupHistory(): BackupHistoryEntry[] {
  const histPath = getHistoryPath();
  if (!fs.existsSync(histPath)) return [];
  try {
    const raw = fs.readFileSync(histPath, 'utf-8');
    const parsed = JSON.parse(raw) as { entries?: BackupHistoryEntry[] };
    return Array.isArray(parsed.entries) ? parsed.entries : [];
  } catch {
    return [];
  }
}

export function appendBackupHistory(
  entry: Omit<BackupHistoryEntry, 'id'>
): BackupHistoryEntry {
  const list = loadBackupHistory();
  const created: BackupHistoryEntry = {
    id: `bkh-${crypto.randomUUID().slice(0, 10)}`,
    ...entry,
  };
  list.unshift(created);
  if (list.length > MAX_HISTORY_ENTRIES) {
    list.length = MAX_HISTORY_ENTRIES;
  }
  writeJsonAtomic(getHistoryPath(), { entries: list });
  return created;
}

export function listLocalBackups(): BackupLocalRecord[] {
  fs.mkdirSync(serverConfig.backupDir, { recursive: true, mode: 0o700 });
  let names: string[];
  try {
    names = fs.readdirSync(serverConfig.backupDir);
  } catch {
    return [];
  }

  const records: BackupLocalRecord[] = [];
  for (const name of names) {
    if (!SAFE_BACKUP_FILENAME_RE.test(name)) continue;
    const full = path.join(serverConfig.backupDir, name);
    try {
      const stat = fs.statSync(full);
      if (!stat.isFile()) continue;
      const source: BackupLocalRecord['source'] = name.includes('-scheduled-')
        ? 'scheduled'
        : name.includes('-prerestore-')
          ? 'pre-restore'
          : 'manual';
      records.push({
        id: name,
        filename: name,
        sizeBytes: stat.size,
        encrypted: name.endsWith('.zip.enc'),
        createdAt: stat.mtime.toISOString(),
        source,
      });
    } catch {
      // Ignore transient stat error
    }
  }

  records.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  return records;
}

export function resolveLocalBackupPath(idOrFilename: string): string {
  const trimmed = String(idOrFilename || '').trim();
  if (!SAFE_BACKUP_FILENAME_RE.test(trimmed) || trimmed.includes('/') || trimmed.includes('\\')) {
    throw new Error('Identificador de backup local inválido.');
  }
  const baseDir = path.resolve(serverConfig.backupDir);
  const resolved = path.resolve(baseDir, trimmed);
  if (!resolved.startsWith(baseDir + path.sep)) {
    throw new Error('Caminho de backup local fora do diretório permitido.');
  }
  return resolved;
}

export function deleteLocalBackup(idOrFilename: string): boolean {
  const fullPath = resolveLocalBackupPath(idOrFilename);
  if (!fs.existsSync(fullPath)) return false;
  fs.unlinkSync(fullPath);
  return true;
}

export function applyLocalRetention(keepCount: number): number {
  const safeKeep = Math.max(1, Math.min(100, Math.floor(keepCount || 7)));
  const all = listLocalBackups();
  if (all.length <= safeKeep) return 0;
  let removed = 0;
  for (const item of all.slice(safeKeep)) {
    try {
      if (deleteLocalBackup(item.filename)) {
        removed += 1;
      }
    } catch {
      // Ignore individual unlink failures
    }
  }
  return removed;
}
