import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type {
  AccessGroup,
  AdminProfile,
  PanelUser,
  PermissionKey,
  SambaGlobalConfig,
  SambaGroup,
  SambaShare,
  SambaUserAccount,
} from '../../shared/types.ts';
import { serverConfig } from '../config.ts';

export interface StoredPanelUser extends PanelUser {
  passwordHash: string;
}

export interface DirectoryMetaRecord {
  owner: string;
  group: string;
  modeOctal: string;
}

export interface StoredSystemSettings {
  mdnsName: string;
  webPort: number;
  updatedAt: string;
}

export interface PersistedState {
  version: number;
  profiles: AdminProfile[];
  groups: AccessGroup[];
  panelUsers: StoredPanelUser[];
  globalConfig: SambaGlobalConfig;
  shares: SambaShare[];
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

function createInitialState(shareRoot: string): PersistedState {
  const now = new Date().toISOString();

  const corpDir = path.join(shareRoot, 'corporativo');
  const financeDir = path.join(shareRoot, 'financeiro');
  const engineeringDir = path.join(shareRoot, 'engenharia');
  const backupsDir = path.join(shareRoot, 'backups');

  // Ensure initial directories exist on disk when in sandbox mode
  if (serverConfig.mode === 'sandbox') {
    for (const dir of [
      corpDir,
      path.join(corpDir, 'politicas'),
      path.join(corpDir, 'modelos'),
      financeDir,
      path.join(financeDir, 'relatorios-2026'),
      engineeringDir,
      path.join(engineeringDir, 'infraestrutura'),
      backupsDir,
    ]) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o770 });
    }
    const readmeFile = path.join(corpDir, 'politicas', 'guia-acesso.txt');
    if (!fs.existsSync(readmeFile)) {
      fs.writeFileSync(
        readmeFile,
        'Diretório corporativo gerenciado pelo SambaGuard.\nProtocolo mínimo: SMB3.\n',
        'utf-8'
      );
    }
  }

  return {
    version: 1,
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
    groups: [
      {
        id: 'group-infra-linux',
        name: 'Infraestrutura Linux',
        description: 'Equipe de servidores Debian/Ubuntu com permissão de controle do serviço smbd/nmbd.',
        permissions: ['service:control', 'config:export', 'logs:read'],
        createdAt: now,
      },
      {
        id: 'group-suporte-n2',
        name: 'Suporte Nível 2',
        description: 'Analistas autorizados a provisionar usuários Samba e ajustar permissões de acesso.',
        permissions: ['users:read', 'users:write', 'permissions:manage', 'directories:browse'],
        createdAt: now,
      },
      {
        id: 'group-seguranca',
        name: 'Segurança e Auditoria',
        description: 'Acompanhamento contínuo de logs de acesso SMB e auditoria de conformidade.',
        permissions: ['logs:read', 'shares:read', 'config:export'],
        createdAt: now,
      },
    ],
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
    shares: [
      {
        id: 'share-corporativo',
        name: 'corporativo',
        path: corpDir,
        comment: 'Documentos institucionais e modelos compartilhados',
        browseable: true,
        readOnly: false,
        guestOk: false,
        validUsers: ['@colaboradores', '@ti-infra'],
        writeList: ['@ti-infra', 'camila.souza'],
        readList: ['@colaboradores'],
        adminUsers: ['@ti-infra'],
        createMask: '0664',
        directoryMask: '0775',
        forceGroup: 'colaboradores',
        inheritAcls: true,
        vfsObjects: ['full_audit', 'acl_xattr'],
        enabled: true,
        updatedAt: now,
      },
      {
        id: 'share-financeiro',
        name: 'financeiro',
        path: financeDir,
        comment: 'Planilhas contábeis e fechamento mensal (acesso restrito)',
        browseable: false,
        readOnly: false,
        guestOk: false,
        validUsers: ['@financeiro', 'rafael.mendes'],
        writeList: ['@financeiro'],
        readList: [],
        adminUsers: ['rafael.mendes'],
        createMask: '0660',
        directoryMask: '0770',
        forceGroup: 'financeiro',
        inheritAcls: true,
        vfsObjects: ['full_audit', 'acl_xattr'],
        enabled: true,
        updatedAt: now,
      },
      {
        id: 'share-engenharia',
        name: 'engenharia',
        path: engineeringDir,
        comment: 'Artefatos de build, ISOs e documentação técnica',
        browseable: true,
        readOnly: false,
        guestOk: false,
        validUsers: ['@engenharia', '@ti-infra'],
        writeList: ['@engenharia', '@ti-infra'],
        readList: [],
        adminUsers: ['@ti-infra'],
        createMask: '0660',
        directoryMask: '2770',
        forceGroup: 'engenharia',
        inheritAcls: true,
        vfsObjects: ['full_audit', 'recycle'],
        enabled: true,
        updatedAt: now,
      },
      {
        id: 'share-backups',
        name: 'backups',
        path: backupsDir,
        comment: 'Repositório somente leitura para restauração de snapshots',
        browseable: false,
        readOnly: true,
        guestOk: false,
        validUsers: ['@ti-infra', 'svc-backup'],
        writeList: ['svc-backup'],
        readList: ['@ti-infra'],
        adminUsers: ['@ti-infra'],
        createMask: '0640',
        directoryMask: '0750',
        forceGroup: 'ti-infra',
        inheritAcls: true,
        vfsObjects: ['full_audit'],
        enabled: true,
        updatedAt: now,
      },
    ],
    sambaUsers: [
      {
        id: 'smb-u-1',
        username: 'rafael.mendes',
        fullName: 'Rafael Mendes',
        unixUid: 1001,
        primaryGroup: 'ti-infra',
        groups: ['ti-infra', 'colaboradores', 'financeiro'],
        enabled: true,
        homeDir: '/home/rafael.mendes',
        createdAt: now,
        passwordLastSet: now,
        mustChangePassword: false,
        passwordMaxAgeDays: 30,
      },
      {
        id: 'smb-u-2',
        username: 'camila.souza',
        fullName: 'Camila Souza',
        unixUid: 1002,
        primaryGroup: 'financeiro',
        groups: ['financeiro', 'colaboradores'],
        enabled: true,
        homeDir: '/home/camila.souza',
        createdAt: now,
        passwordLastSet: now,
        mustChangePassword: true,
        passwordMaxAgeDays: 30,
      },
      {
        id: 'smb-u-3',
        username: 'lucas.ferreira',
        fullName: 'Lucas Ferreira',
        unixUid: 1003,
        primaryGroup: 'engenharia',
        groups: ['engenharia', 'colaboradores'],
        enabled: true,
        homeDir: '/home/lucas.ferreira',
        createdAt: now,
        passwordLastSet: now,
        mustChangePassword: false,
        passwordMaxAgeDays: 30,
      },
      {
        id: 'smb-u-4',
        username: 'svc-backup',
        fullName: 'Serviço de Backup Automatizado',
        unixUid: 1050,
        primaryGroup: 'ti-infra',
        groups: ['ti-infra'],
        enabled: true,
        homeDir: '/var/lib/sambaguard/backup',
        createdAt: now,
        passwordLastSet: now,
        mustChangePassword: false,
        passwordMaxAgeDays: 90,
      },
    ],
    sambaGroups: [
      {
        id: 'smb-g-1',
        name: 'ti-infra',
        gid: 2001,
        description: 'Administradores de sistemas Linux e storage',
        members: ['rafael.mendes', 'svc-backup'],
      },
      {
        id: 'smb-g-2',
        name: 'financeiro',
        gid: 2002,
        description: 'Controladoria e gestão financeira',
        members: ['rafael.mendes', 'camila.souza'],
      },
      {
        id: 'smb-g-3',
        name: 'engenharia',
        gid: 2003,
        description: 'Engenharia de software e DevOps',
        members: ['lucas.ferreira'],
      },
      {
        id: 'smb-g-4',
        name: 'colaboradores',
        gid: 2004,
        description: 'Grupo corporativo base de leitura',
        members: ['rafael.mendes', 'camila.souza', 'lucas.ferreira'],
      },
    ],
    directoryMeta: {
      [corpDir]: { owner: 'root', group: 'colaboradores', modeOctal: '0775' },
      [financeDir]: { owner: 'root', group: 'financeiro', modeOctal: '0770' },
      [engineeringDir]: { owner: 'root', group: 'engenharia', modeOctal: '2770' },
      [backupsDir]: { owner: 'svc-backup', group: 'ti-infra', modeOctal: '0750' },
    },
    systemSettings: {
      mdnsName: getDefaultMdnsName(),
      webPort: serverConfig.port,
      updatedAt: now,
    },
  };
}

class StateStore {
  private filePath: string;
  private state: PersistedState;
  private lastMtimeMs = 0;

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
      parsed.systemSettings = {
        mdnsName: getDefaultMdnsName(),
        webPort: serverConfig.port,
        updatedAt: new Date().toISOString(),
      };
      migrated = true;
    } else {
      if (parsed.systemSettings.mdnsName === 'localhost') {
        parsed.systemSettings.mdnsName = 'sambaguard';
        migrated = true;
      }
      if (typeof parsed.systemSettings.webPort !== 'number') {
        parsed.systemSettings.webPort = serverConfig.port;
        migrated = true;
      }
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
}

export const stateStore = new StateStore();
