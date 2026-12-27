/**
 * Shared domain types for SambaGuard Web Manager.
 * Used across both Express backend modules and React frontend views.
 */

export type PermissionKey =
  | 'shares:read'
  | 'shares:write'
  | 'shares:delete'
  | 'directories:browse'
  | 'directories:write'
  | 'users:read'
  | 'users:write'
  | 'permissions:manage'
  | 'logs:read'
  | 'service:control'
  | 'rbac:manage'
  | 'config:export'
  | 'files:access';

export interface PermissionMeta {
  key: PermissionKey;
  label: string;
  category:
    | 'Compartilhamentos'
    | 'Diretórios'
    | 'Arquivos Web'
    | 'Usuários Samba'
    | 'Logs e Serviço'
    | 'Administração';
  description: string;
}

export const PERMISSION_CATALOG: PermissionMeta[] = [
  {
    key: 'shares:read',
    label: 'Visualizar compartilhamentos',
    category: 'Compartilhamentos',
    description: 'Listar compartilhamentos SMB, regras de acesso e inspecionar smb.conf.',
  },
  {
    key: 'shares:write',
    label: 'Criar e editar compartilhamentos',
    category: 'Compartilhamentos',
    description: 'Adicionar, alterar parâmetros e aplicar configurações em smb.conf.',
  },
  {
    key: 'shares:delete',
    label: 'Remover compartilhamentos',
    category: 'Compartilhamentos',
    description: 'Excluir seções de compartilhamento do arquivo smb.conf.',
  },
  {
    key: 'directories:browse',
    label: 'Explorar diretórios Linux',
    category: 'Diretórios',
    description: 'Navegar pelos diretórios permitidos sob a raiz de compartilhamentos.',
  },
  {
    key: 'directories:write',
    label: 'Criar pastas e editar POSIX/ACL',
    category: 'Diretórios',
    description: 'Criar subdiretórios e alterar modo octal, proprietário e grupo Linux.',
  },
  {
    key: 'users:read',
    label: 'Visualizar usuários e grupos Samba',
    category: 'Usuários Samba',
    description: 'Consultar contas Samba cadastradas e grupos associados.',
  },
  {
    key: 'users:write',
    label: 'Gerenciar usuários e grupos Samba',
    category: 'Usuários Samba',
    description: 'Criar, habilitar, desabilitar contas Samba e definir senhas SMB.',
  },
  {
    key: 'permissions:manage',
    label: 'Editar matriz de permissões SMB',
    category: 'Usuários Samba',
    description: 'Alterar listas valid users, write list, read list e admin users por pasta.',
  },
  {
    key: 'logs:read',
    label: 'Monitorar logs em tempo real',
    category: 'Logs e Serviço',
    description: 'Acompanhar stream ao vivo de smbd/nmbd/auditoria e exportar registros.',
  },
  {
    key: 'service:control',
    label: 'Controlar daemons Samba',
    category: 'Logs e Serviço',
    description: 'Executar validação testparm, recarregar e reiniciar smbd/nmbd.',
  },
  {
    key: 'rbac:manage',
    label: 'Administrar acesso ao painel',
    category: 'Administração',
    description: 'Gerenciar contas do painel, perfis administrativos e grupos de permissão.',
  },
  {
    key: 'config:export',
    label: 'Exportar configurações e pacotes',
    category: 'Administração',
    description: 'Baixar smb.conf, revisar manifesto Debian (.deb) e configuração systemd.',
  },
  {
    key: 'files:access',
    label: 'Acessar arquivos via Web (baixar e enviar)',
    category: 'Arquivos Web',
    description: 'Navegar nos compartilhamentos autorizados pelo navegador para baixar e enviar arquivos.',
  },
];

export interface AdminProfile {
  id: string;
  name: string;
  description: string;
  permissions: PermissionKey[];
  isSystem?: boolean;
  createdAt: string;
}

export interface AccessGroup {
  id: string;
  name: string;
  description: string;
  permissions: PermissionKey[];
  createdAt: string;
}

export const DEFAULT_SESSION_IDLE_TIMEOUT_MINUTES = 60;
export const MIN_SESSION_IDLE_TIMEOUT_MINUTES = 5;
export const MAX_SESSION_IDLE_TIMEOUT_MINUTES = 720;
export const DEFAULT_MAX_CONCURRENT_SESSIONS = 3;
export const MIN_MAX_CONCURRENT_SESSIONS = 1;
export const MAX_MAX_CONCURRENT_SESSIONS = 20;
export const SESSION_MAX_LIFETIME_HOURS = 12;

export type SessionTerminationCode =
  | 'SESSION_IDLE_EXPIRED'
  | 'SESSION_LIMIT_EXCEEDED'
  | 'SESSION_EXPIRED'
  | 'SESSION_REVOKED';

export interface GlobalSessionPolicy {
  sessionIdleTimeoutMinutes: number; // 0 = disabled (max 12h lifetime only), or 5..720
  maxConcurrentSessions: number; // 0 = unlimited, or 1..20
  requireAdminTwoFactor: boolean; // true = administrators with rbac:manage must activate 2FA
}

export interface EffectiveSessionPolicy {
  idleTimeoutMinutes: number;
  maxConcurrentSessions: number;
  idleTimeoutSource: 'global' | 'custom';
  maxConcurrentSessionsSource: 'global' | 'custom';
}

export interface PanelUser {
  id: string;
  username: string;
  fullName: string;
  email: string;
  profileId: string;
  groupIds: string[];
  active: boolean;
  mustChangePassword: boolean;
  passwordMaxAgeDays: number; // 0 = sem expiração; padrão = 30
  passwordLastChangedAt: string;
  createdAt: string;
  lastLoginAt: string | null;
  twoFactorEnabled?: boolean;
  twoFactorEnabledAt?: string | null;
  twoFactorRecoveryCodesRemaining?: number;
  twoFactorPromptSnoozedUntil?: string | null;
  sessionIdleTimeoutMinutes?: number | null; // null = global, 0 = disabled, 5..720 = custom
  maxConcurrentSessions?: number | null; // null = global, 0 = unlimited, 1..20 = custom
}

export interface AuthenticatedUser extends PanelUser {
  profileName: string;
  groupNames: string[];
  effectivePermissions: PermissionKey[];
  passwordExpiresAt: string | null;
  passwordExpired: boolean;
  passwordDaysRemaining: number | null;
  passwordChangeRequired: boolean;
  twoFactorEnabled: boolean;
  twoFactorEnabledAt: string | null;
  twoFactorRecoveryCodesRemaining: number;
  twoFactorPromptSnoozedUntil: string | null;
  twoFactorSetupRequired: boolean;
  sessionIdleTimeoutMinutes: number | null;
  maxConcurrentSessions: number | null;
  effectiveSessionPolicy: EffectiveSessionPolicy;
}

export interface TwoFactorLoginChallenge {
  requiresTwoFactor: true;
  challengeToken: string;
  username: string;
  expiresInSeconds: number;
}

export interface TwoFactorSetupStartResponse {
  secret: string;
  otpauthUri: string;
  issuer: string;
  accountName: string;
  expiresInSeconds: number;
}

export interface TwoFactorStatusResponse {
  enabled: boolean;
  enabledAt: string | null;
  recoveryCodesRemaining: number;
  promptSnoozedUntil: string | null;
  supported: boolean;
}

export interface SambaGlobalConfig {
  workgroup: string;
  serverString: string;
  serverRole: string;
  minProtocol: string;
  maxProtocol: string;
  logLevel: number;
  maxLogSize: number;
  mapToGuest: string;
  usershareAllowGuests: boolean;
}

export interface SambaShare {
  id: string;
  name: string;
  path: string;
  comment: string;
  browseable: boolean;
  readOnly: boolean;
  guestOk: boolean;
  validUsers: string[];
  writeList: string[];
  readList: string[];
  adminUsers: string[];
  createMask: string;
  directoryMask: string;
  forceGroup: string;
  inheritAcls: boolean;
  vfsObjects: string[];
  enabled: boolean;
  expiresAt?: string | null;
  updatedAt: string;
}

export interface SambaUserAccount {
  id: string;
  username: string;
  fullName: string;
  unixUid: number;
  primaryGroup: string;
  groups: string[];
  enabled: boolean;
  homeDir: string;
  createdAt: string;
  passwordLastSet: string;
  mustChangePassword: boolean;
  passwordMaxAgeDays: number; // 0 = sem expiração; padrão = 30
}

export interface SambaGroup {
  id: string;
  name: string;
  gid: number;
  description: string;
  members: string[];
}

export interface DirectoryEntry {
  name: string;
  path: string;
  relativePath: string;
  isDirectory: boolean;
  sizeBytes: number;
  modeOctal: string;
  modeSymbolic: string;
  owner: string;
  group: string;
  modifiedAt: string;
  linkedShares: string[];
}

export type WebShareAccessLevel = 'none' | 'read' | 'write';

export type DelegatedItemType = 'share' | 'folder' | 'file';

export interface DelegatedShareGrant {
  id: string;
  baseShareId: string;
  baseShareName: string;
  itemType: DelegatedItemType;
  subPath: string; // '' for entire share, or relative path inside base share
  itemName: string;
  sambaShareName: string; // base share name (when itemType==='share') or generated SMB share name
  ownerUsername: string;
  targetUsername: string;
  access: 'read' | 'write';
  createdAt: string;
  expiresAt: string | null; // ISO timestamp; null = sem expiração
  active: boolean;
  note?: string;
}

export interface CollaboratorOption {
  username: string;
  fullName: string;
}

export interface WebShareSummary {
  id: string;
  name: string;
  comment: string;
  readOnly: boolean;
  access: 'read' | 'write';
  canDelegate?: boolean;
  isDelegated?: boolean;
  delegationId?: string;
  delegatedItemType?: DelegatedItemType;
  delegatedBy?: string;
  expiresAt?: string | null;
}

export type PreviewKind = 'image' | 'pdf' | null;

export interface WebFileEntry {
  name: string;
  relativePath: string;
  isDirectory: boolean;
  sizeBytes: number;
  modifiedAt: string;
  previewKind?: PreviewKind;
}

export type LogLevel = 'info' | 'warn' | 'error' | 'audit';
export type LogSource = 'smbd' | 'nmbd' | 'audit' | 'systemd' | 'panel';
export type LogViewMode = 'simple' | 'detailed';

export const DEFAULT_LOG_RETENTION_DAYS = 7;
export const MIN_LOG_RETENTION_DAYS = 1;
export const MAX_LOG_RETENTION_DAYS = 365;

export interface LogRetentionConfig {
  retentionDays: number; // padrão = 7 (1 semana), intervalo 1..365
  defaultViewMode: LogViewMode;
  updatedAt: string;
}

export interface LogStorageStats {
  storedDaysCount: number;
  totalEventsStored: number;
  totalSizeBytes: number;
  oldestTimestamp: string | null;
  newestTimestamp: string | null;
  logDirPath: string;
}

export interface LogEntry {
  id: string;
  timestamp: string;
  source: LogSource;
  level: LogLevel;
  action: string;
  message: string;
  clientIp?: string;
  username?: string;
  share?: string;
  host?: string;
  pid?: number;
  details?: Record<string, unknown>;
}

export interface ServiceStatus {
  name: 'smbd' | 'nmbd' | 'sambaguard-web';
  active: boolean;
  state: 'active' | 'reloading' | 'stopped';
  pid: number;
  uptimeSeconds: number;
  memoryMb: number;
}

export type MdnsMode = 'avahi' | 'native-mdns' | 'standby';

export interface MdnsStatus {
  hostname: string;
  url: string;
  ip: string | null;
  mode: MdnsMode;
  active: boolean;
  detail: string;
  protocol: 'http' | 'https';
  port: number;
}

export interface SystemOverview {
  mode: 'system' | 'sandbox';
  hostname: string;
  osPrettyName: string;
  kernel: string;
  arch: string;
  sambaVersion: string;
  smbConfPath: string;
  shareRootPath: string;
  logDirPath: string;
  uptimeSeconds: number;
  services: ServiceStatus[];
  mdns?: MdnsStatus;
  counts: {
    shares: number;
    activeShares: number;
    sambaUsers: number;
    sambaGroups: number;
    panelUsers: number;
    activeSessions: number;
  };
}

export interface TlsCertificateInfo {
  enabled: boolean;
  mode: 'none' | 'custom' | 'self-signed';
  hasFiles: boolean;
  commonName: string | null;
  subject: string | null;
  issuer: string | null;
  subjectAltName: string | null;
  validFrom: string | null;
  validTo: string | null;
  fingerprint256: string | null;
  updatedAt: string | null;
}

export interface SystemSettings {
  mdnsName: string;
  webPort: number;
  httpsPort: number;
  tlsEnabled: boolean;
  activeProtocol: 'http' | 'https';
  activePort: number;
  restartRequired: boolean;
  avahiInstalled: boolean;
  avahiActive: boolean;
  mdns?: MdnsStatus;
  mode: 'system' | 'sandbox';
  updatedAt: string;
}

export interface ConnectionGuideInfo {
  mdnsName: string;
  mdnsHost: string;
  workgroup: string;
  webPort: number;
  httpsPort: number;
  tlsEnabled: boolean;
  serverLanIps: string[];
  username: string;
  shares: Array<{
    id: string;
    name: string;
    comment: string;
    access: 'read' | 'write';
  }>;
}

export type BackupRemoteType =
  | 'none'
  | 'gdrive'
  | 'onedrive'
  | 'dropbox'
  | 'mega'
  | 's3'
  | 'webdav'
  | 'folder'
  | 'http';
export type BackupScheduleFrequency = 'daily' | 'weekly' | 'interval';

export interface BackupInventory {
  dbSizeBytes: number;
  attachmentsSizeBytes: number;
  attachmentsCount: number;
  totalSizeBytes: number;
  shareRootPath: string;
  externalSharePaths: string[];
  records: {
    panelUsers: number;
    profiles: number;
    groups: number;
    shares: number;
    sambaUsers: number;
    sambaGroups: number;
    delegatedShares: number;
    tlsFiles: number;
  };
  lastBackupAt: string | null;
}

export interface BackupGDrivePublicConfig {
  authMode: 'oauth' | 'service_account';
  clientId: string;
  hasClientSecret: boolean;
  hasRefreshToken: boolean;
  hasServiceAccountJson: boolean;
  folderId: string;
  sharedDriveId: string;
}

export interface BackupOneDrivePublicConfig {
  tenantId: string;
  clientId: string;
  hasClientSecret: boolean;
  hasRefreshToken: boolean;
  folderPath: string;
  driveId: string;
}

export interface BackupDropboxPublicConfig {
  appKey: string;
  hasAppSecret: boolean;
  hasRefreshToken: boolean;
  hasAccessToken: boolean;
  folderPath: string;
}

export interface BackupMegaPublicConfig {
  mode: 's4' | 'webdav';
  s4Region: string;
  s4Endpoint: string;
  s4Bucket: string;
  s4Prefix: string;
  s4AccessKeyId: string;
  hasS4SecretAccessKey: boolean;
  webdavUrl: string;
  webdavUsername: string;
  hasWebdavPassword: boolean;
}

export interface BackupS3PublicConfig {
  endpoint: string;
  region: string;
  bucket: string;
  prefix: string;
  accessKeyId: string;
  hasSecretAccessKey: boolean;
  forcePathStyle: boolean;
}

export interface BackupWebDavPublicConfig {
  url: string;
  username: string;
  hasPassword: boolean;
}

export interface BackupFolderPublicConfig {
  path: string;
}

export interface BackupHttpPublicConfig {
  url: string;
  method: 'PUT' | 'POST';
  hasBearerToken: boolean;
}

export interface BackupRemoteConfigPublic {
  type: BackupRemoteType;
  retentionCount: number;
  includeShareFiles: boolean;
  gdrive: BackupGDrivePublicConfig;
  onedrive: BackupOneDrivePublicConfig;
  dropbox: BackupDropboxPublicConfig;
  mega: BackupMegaPublicConfig;
  s3: BackupS3PublicConfig;
  webdav: BackupWebDavPublicConfig;
  folder: BackupFolderPublicConfig;
  http: BackupHttpPublicConfig;
  updatedAt: string | null;
}

export interface BackupScheduleConfigPublic {
  enabled: boolean;
  frequency: BackupScheduleFrequency;
  timeOfDay: string; // "HH:MM"
  daysOfWeek: number[]; // 0 (Dom) .. 6 (Sab)
  intervalHours: number; // 1 .. 168
  localRetentionCount: number; // 1 .. 100
  includeShareFiles: boolean;
  pushToRemote: boolean;
  hasDefaultPassword: boolean;
  lastRunAt: string | null;
  nextRunAt: string | null;
  updatedAt: string | null;
}

export interface BackupLocalRecord {
  id: string;
  filename: string;
  sizeBytes: number;
  encrypted: boolean;
  createdAt: string;
  source: 'manual' | 'scheduled' | 'pre-restore';
}

export interface BackupHistoryEntry {
  id: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  kind: 'manual-download' | 'local-copy' | 'remote-push' | 'scheduled' | 'restore';
  destination: string;
  sizeBytes: number;
  encrypted: boolean;
  status: 'success' | 'error';
  message: string;
  triggeredBy: string;
}

export interface BackupManifestSummary {
  formatVersion: number;
  app: string;
  createdAt: string;
  legacy: boolean;
  stateSha256: string;
  hasSambaPassdb?: boolean;
  counts: {
    panelUsers: number;
    profiles: number;
    groups: number;
    shares: number;
    sambaUsers: number;
    sambaGroups: number;
    shareFiles: number;
    tlsFiles: number;
  };
}

export interface BackupInspectResult {
  uploadId: string;
  filename: string;
  sizeBytes: number;
  encrypted: boolean;
  requiresPassword: boolean;
  passwordError?: string;
  manifest?: BackupManifestSummary;
}

export interface BackupRestoreOsSyncSummary {
  mode: 'system' | 'sandbox';
  groupsSynced: number;
  usersSynced: number;
  sambaPassdbRestored: boolean;
  sharesSynced: number;
  directoryPermissionsSynced: number;
  systemSettingsApplied: boolean;
  smbdReloaded: boolean;
  portableSecretsMigrated: boolean;
  restartRecommended: boolean;
  targetProtocol: 'http' | 'https';
  targetPort: number;
}

export interface BackupRestoreResult {
  ok: true;
  preservedCurrentUsers: boolean;
  restoredCounts: {
    panelUsers: number;
    profiles: number;
    groups: number;
    shares: number;
    sambaUsers: number;
    sambaGroups: number;
    shareFiles: number;
    tlsFiles: number;
  };
  osSync: BackupRestoreOsSyncSummary;
  warnings: string[];
}

export interface BackupOverviewResponse {
  inventory: BackupInventory;
  remote: BackupRemoteConfigPublic;
  schedule: BackupScheduleConfigPublic;
  localBackups: BackupLocalRecord[];
  history: BackupHistoryEntry[];
  hasEncryptionKeyEnv: boolean;
}




