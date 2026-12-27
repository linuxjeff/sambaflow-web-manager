import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  type AccessGroup,
  type AdminProfile,
  DEFAULT_LOG_RETENTION_DAYS,
  DEFAULT_MAX_CONCURRENT_SESSIONS,
  DEFAULT_SESSION_IDLE_TIMEOUT_MINUTES,
  type DelegatedShareGrant,
  type GlobalSessionPolicy,
  type LogRetentionConfig,
  type PanelUser,
  type PermissionKey,
  type SambaGlobalConfig,
  type SambaGroup,
  type SambaShare,
  type SambaUserAccount,
} from '../../shared/types.ts';
import { serverConfig } from '../config.ts';

export interface StoredPanelUser extends PanelUser {
  passwordHash: string;
  twoFactorEnabled?: boolean;
  twoFactorSecret?: string | null;
  twoFactorEnabledAt?: string | null;
  twoFactorRecoveryCodeHashes?: string[];
  twoFactorLastUsedStep?: number | null;
  twoFactorPromptSnoozedUntil?: string | null;
}

export interface DirectoryMetaRecord {
  owner: string;
  group: string;
  modeOctal: string;
}

export interface StoredTlsSettings {
  enabled: boolean;
  mode: 'none' | 'custom' | 'self-signed';
  updatedAt: string | null;
}

export interface StoredSystemSettings {
  mdnsName: string;
  webPort: number;
  httpsPort: number;
  tls: StoredTlsSettings;
  sessionPolicy: GlobalSessionPolicy;
  logRetention: LogRetentionConfig;
  updatedAt: string;
}

export const DEFAULT_GLOBAL_SESSION_POLICY: GlobalSessionPolicy = {
  sessionIdleTimeoutMinutes: DEFAULT_SESSION_IDLE_TIMEOUT_MINUTES,
  maxConcurrentSessions: DEFAULT_MAX_CONCURRENT_SESSIONS,
  requireAdminTwoFactor: false,
};

export function createDefaultLogRetentionConfig(now = new Date().toISOString()): LogRetentionConfig {
  return {
    retentionDays: DEFAULT_LOG_RETENTION_DAYS,
    defaultViewMode: 'simple',
    updatedAt: now,
  };
}

export interface PersistedState {
  version: number;
  profiles: AdminProfile[];
  groups: AccessGroup[];
  panelUsers: StoredPanelUser[];
  globalConfig: SambaGlobalConfig;
  shares: SambaShare[];
  delegatedShares: DelegatedShareGrant[];
  sambaUsers: SambaUserAccount[];
  sambaGroups: SambaGroup[];
  directoryMeta: Record<string, DirectoryMetaRecord>;
  systemSettings: StoredSystemSettings;
}

function getDefaultMdnsName(): string {
  const raw = os.hostname().split('.')[0]?.toLowerCase() ?? 'sambaguard';
  const cleaned = raw.replace(/[^a-z0-9-]/g, '-').replace(/^-+|-+$/g, '').slice(0, 63);
  if (!cleaned || cleaned.length < 2 || cleaned === 'localhost') {
    return 'sambaguard';
  }
  return cleaned;
}

const ALL_PERMISSIONS: PermissionKey[] = [
  'shares:read',
  'shares:write',
  'shares:delete',
  'directories:browse',
  'directories:write',
  'users:read',
  'users:write',
  'permissions:manage',
  'logs:read',
  'service:control',
  'rbac:manage',
  'config:export',
  'files:access',
];

function createInitialState(_shareRoot: string): PersistedState {
  const now = new Date().toISOString();

  return {
    version: 2,
    profiles: [
      {
        id: 'profile-super-admin',
        name: 'Super Administrador',
        description: 'Acesso integral a compartilhamentos, diretórios, usuários Samba, serviços systemd e RBAC.',
        permissions: [...ALL_PERMISSIONS],
        isSystem: true,
        createdAt: now,
      },
      {
        id: 'profile-samba-operator',
        name: 'Operador Samba',
        description: 'Gerencia compartilhamentos, diretórios, contas Samba e permissões sem alterar RBAC.',
        permissions: [
          'shares:read',
          'shares:write',
          'directories:browse',
          'directories:write',
          'users:read',
          'users:write',
          'permissions:manage',
          'logs:read',
          'service:control',
          'files:access',
        ],
        isSystem: true,
        createdAt: now,
      },
      {
        id: 'profile-auditor',
        name: 'Auditor de Conformidade',
        description: 'Leitura de compartilhamentos, usuários, logs em tempo real e exportação de smb.conf.',
        permissions: [
          'shares:read',
          'directories:browse',
          'users:read',
          'logs:read',
          'config:export',
          'files:access',
        ],
        isSystem: true,
        createdAt: now,
      },
      {
        id: 'profile-web-files',
        name: 'Usuário de Arquivos Web',
        description: 'Acesso simplificado pelo navegador para baixar e enviar arquivos apenas nos compartilhamentos autorizados.',
        permissions: ['files:access'],
        isSystem: true,
        createdAt: now,
      },
    ],
    groups: [],
    panelUsers: [],
    globalConfig: {
      workgroup: 'WORKGROUP',
      serverString: 'SambaGuard File Server (%h)',
      serverRole: 'standalone server',
      minProtocol: 'SMB2_10',
      maxProtocol: 'SMB3_11',
      logLevel: 2,
      maxLogSize: 5000,
      mapToGuest: 'Bad User',
      usershareAllowGuests: false,
    },
    shares: [],
    delegatedShares: [],
    sambaUsers: [],
    sambaGroups: [],
    directoryMeta: {},
    systemSettings: {
      mdnsName: getDefaultMdnsName(),
      webPort: serverConfig.mode === 'system' ? serverConfig.port : 80,
      httpsPort: serverConfig.httpsPort || 443,
      tls: {
        enabled: false,
        mode: 'none',
        updatedAt: null,
      },
      sessionPolicy: { ...DEFAULT_GLOBAL_SESSION_POLICY },
      logRetention: createDefaultLogRetentionConfig(now),
      updatedAt: now,
    },
  };
}

const DISK_STAT_THROTTLE_MS = 2_000;

class StateStore {
  private filePath: string;
  private state: PersistedState;
  private lastMtimeMs = 0;
  private lastStatCheckMs = 0;

  constructor() {
    this.filePath = path.join(serverConfig.dataDir, 'state.json');
    this.state = this.load();
  }

  private migrateState(parsed: PersistedState): boolean {
    let migrated = false;
    for (const p of parsed.profiles ?? []) {
      if (
        (p.id === 'profile-super-admin' ||
          p.id === 'profile-samba-operator' ||
          p.id === 'profile-auditor') &&
        !p.permissions.includes('files:access')
      ) {
        p.permissions.push('files:access');
        migrated = true;
      }
    }
    if (!parsed.profiles.some((p) => p.id === 'profile-web-files')) {
      parsed.profiles.push({
        id: 'profile-web-files',
        name: 'Usuário de Arquivos Web',
        description:
          'Acesso simplificado pelo navegador para baixar e enviar arquivos apenas nos compartilhamentos autorizados.',
        permissions: ['files:access'],
        isSystem: true,
        createdAt: new Date().toISOString(),
      });
      migrated = true;
    }
    for (const u of parsed.panelUsers ?? []) {
      if (typeof u.mustChangePassword !== 'boolean') {
        u.mustChangePassword = false;
        migrated = true;
      }
      if (typeof u.passwordMaxAgeDays !== 'number') {
        u.passwordMaxAgeDays = 30;
        migrated = true;
      }
      if (!u.passwordLastChangedAt) {
        u.passwordLastChangedAt = u.createdAt || new Date().toISOString();
        migrated = true;
      }
      if (typeof u.twoFactorEnabled !== 'boolean') {
        u.twoFactorEnabled = false;
        migrated = true;
      }
      if (u.twoFactorSecret === undefined) {
        u.twoFactorSecret = null;
        migrated = true;
      }
      if (u.twoFactorEnabledAt === undefined) {
        u.twoFactorEnabledAt = null;
        migrated = true;
      }
      if (!Array.isArray(u.twoFactorRecoveryCodeHashes)) {
        u.twoFactorRecoveryCodeHashes = [];
        migrated = true;
      }
      if (u.twoFactorLastUsedStep === undefined) {
        u.twoFactorLastUsedStep = null;
        migrated = true;
      }
      if (u.twoFactorPromptSnoozedUntil === undefined) {
        u.twoFactorPromptSnoozedUntil = null;
        migrated = true;
      }
      if (u.sessionIdleTimeoutMinutes === undefined) {
        u.sessionIdleTimeoutMinutes = null;
        migrated = true;
      }
      if (u.maxConcurrentSessions === undefined) {
        u.maxConcurrentSessions = null;
        migrated = true;
      }
    }
    for (const su of parsed.sambaUsers ?? []) {
      if (typeof su.mustChangePassword !== 'boolean') {
        su.mustChangePassword = false;
        migrated = true;
      }
      if (typeof su.passwordMaxAgeDays !== 'number') {
        su.passwordMaxAgeDays = 30;
        migrated = true;
      }
    }
    if (!parsed.systemSettings || typeof parsed.systemSettings.mdnsName !== 'string') {
      const now = new Date().toISOString();
      parsed.systemSettings = {
        mdnsName: getDefaultMdnsName(),
        webPort: serverConfig.mode === 'system' ? serverConfig.port : 80,
        httpsPort: serverConfig.httpsPort || 443,
        tls: {
          enabled: false,
          mode: 'none',
          updatedAt: null,
        },
        sessionPolicy: { ...DEFAULT_GLOBAL_SESSION_POLICY },
        logRetention: createDefaultLogRetentionConfig(now),
        updatedAt: now,
      };
      migrated = true;
    } else {
      if (parsed.systemSettings.mdnsName === 'localhost') {
        parsed.systemSettings.mdnsName = 'sambaguard';
        migrated = true;
      }
      if (typeof parsed.systemSettings.webPort !== 'number') {
        parsed.systemSettings.webPort = serverConfig.mode === 'system' ? serverConfig.port : 80;
        migrated = true;
      }
      if (typeof parsed.systemSettings.httpsPort !== 'number') {
        parsed.systemSettings.httpsPort = serverConfig.httpsPort || 443;
        migrated = true;
      }
      if (!parsed.systemSettings.tls || typeof parsed.systemSettings.tls.enabled !== 'boolean') {
        parsed.systemSettings.tls = {
          enabled: false,
          mode: 'none',
          updatedAt: null,
        };
        migrated = true;
      }
      if (
        !parsed.systemSettings.sessionPolicy ||
        typeof parsed.systemSettings.sessionPolicy.sessionIdleTimeoutMinutes !== 'number' ||
        typeof parsed.systemSettings.sessionPolicy.maxConcurrentSessions !== 'number'
      ) {
        parsed.systemSettings.sessionPolicy = { ...DEFAULT_GLOBAL_SESSION_POLICY };
        migrated = true;
      } else if (typeof parsed.systemSettings.sessionPolicy.requireAdminTwoFactor !== 'boolean') {
        parsed.systemSettings.sessionPolicy.requireAdminTwoFactor = false;
        migrated = true;
      }
      if (
        !parsed.systemSettings.logRetention ||
        typeof parsed.systemSettings.logRetention.retentionDays !== 'number'
      ) {
        parsed.systemSettings.logRetention = createDefaultLogRetentionConfig();
        migrated = true;
      } else if (
        parsed.systemSettings.logRetention.defaultViewMode !== 'simple' &&
        parsed.systemSettings.logRetention.defaultViewMode !== 'detailed'
      ) {
        parsed.systemSettings.logRetention.defaultViewMode = 'simple';
        migrated = true;
      }
    }
    if (!Array.isArray(parsed.delegatedShares)) {
      parsed.delegatedShares = [];
      migrated = true;
    }
    return migrated;
  }

  private load(): PersistedState {
    if (fs.existsSync(this.filePath)) {
      let raw: string;
      try {
        raw = fs.readFileSync(this.filePath, 'utf-8');
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code === 'EACCES' || code === 'EPERM') {
          throw new Error(
            `Sem permissão para ler ${this.filePath} (${code}). Verifique o proprietário de ${serverConfig.dataDir}.`
          );
        }
        throw err;
      }

      try {
        const parsed = JSON.parse(raw) as PersistedState;
        if (parsed && Array.isArray(parsed.profiles) && Array.isArray(parsed.shares)) {
          const migrated = this.migrateState(parsed);
          if (migrated) {
            this.persist(parsed);
          } else {
            this.refreshMtime();
          }
          return parsed;
        }
      } catch {
        // Preserve corrupted file as backup before reinitializing cleanly
        try {
          const backupPath = `${this.filePath}.corrupt.${Date.now()}`;
          fs.copyFileSync(this.filePath, backupPath);
        } catch {
          // Ignore backup failure
        }
      }
    }
    const initial = createInitialState(serverConfig.shareRootPath);
    this.persist(initial);
    return initial;
  }

  private refreshMtime(): void {
    try {
      this.lastMtimeMs = fs.statSync(this.filePath).mtimeMs;
      this.lastStatCheckMs = Date.now();
    } catch {
      // Ignore stat error
    }
  }

  private persist(nextState: PersistedState): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true, mode: 0o750 });
    const tmpPath = `${this.filePath}.${process.pid}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(nextState, null, 2), { encoding: 'utf-8', mode: 0o600 });
    fs.renameSync(tmpPath, this.filePath);
    this.refreshMtime();
  }

  public get(): PersistedState {
    const now = Date.now();
    if (now - this.lastStatCheckMs < DISK_STAT_THROTTLE_MS) {
      return this.state;
    }
    this.lastStatCheckMs = now;
    try {
      if (fs.existsSync(this.filePath)) {
        const stat = fs.statSync(this.filePath);
        if (stat.mtimeMs > this.lastMtimeMs) {
          const raw = fs.readFileSync(this.filePath, 'utf-8');
          const parsed = JSON.parse(raw) as PersistedState;
          if (parsed && Array.isArray(parsed.profiles) && Array.isArray(parsed.shares)) {
            this.migrateState(parsed);
            this.state = parsed;
            this.lastMtimeMs = stat.mtimeMs;
          }
        }
      }
    } catch {
      // Keep last valid in-memory state if external read transiently fails
    }
    return this.state;
  }

  public update(mutator: (draft: PersistedState) => void): PersistedState {
    const draft = structuredClone(this.get());
    mutator(draft);
    this.persist(draft);
    this.state = draft;
    return this.state;
  }

  public replaceState(nextState: PersistedState): PersistedState {
    const cloned = structuredClone(nextState);
    this.migrateState(cloned);
    this.persist(cloned);
    this.state = cloned;
    return this.state;
  }
}

export const stateStore = new StateStore();
