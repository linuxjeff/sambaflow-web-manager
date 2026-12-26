import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

export interface ServerConfig {
  port: number;
  httpsPort: number;
  bindHost: string;
  trustProxy: boolean;
  tlsEnabledEnv: boolean | null;
  mode: 'system' | 'sandbox';
  dataDir: string;
  tlsDir: string;
  backupDir: string;
  backupTempDir: string;
  smbConfPath: string;
  shareRootPath: string;
  logDirPath: string;
  sessionSecret: string;
  backupEncryptionKey: string;
  hasBackupEncryptionKeyEnv: boolean;
  adminUsernameEnv: string;
  adminPasswordEnv: string;
  mdnsHostnameEnv: string;
}

function canUseSystemSamba(smbConfPath: string): boolean {
  try {
    const smbdExists =
      fs.existsSync('/usr/sbin/smbd') ||
      fs.existsSync('/sbin/smbd') ||
      fs.existsSync('/usr/bin/smbd');
    if (!smbdExists) return false;
    if (!fs.existsSync(smbConfPath)) return false;
    fs.accessSync(smbConfPath, fs.constants.R_OK | fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

export function loadConfig(): ServerConfig {
  const requestedMode = (process.env.SAMBA_MODE || 'auto').toLowerCase();
  const dataDir = path.resolve(process.env.DATA_DIR || path.join(process.cwd(), 'data'));
  const tlsDir = path.join(dataDir, 'tls');
  const backupDir = path.join(dataDir, 'backups');
  const backupTempDir = path.join(dataDir, 'backup-tmp');

  const systemConf = process.env.SAMBA_CONF_PATH || '/etc/samba/smb.conf';
  const isSystem =
    requestedMode === 'system' ||
    (requestedMode === 'auto' && canUseSystemSamba(systemConf));

  const mode: 'system' | 'sandbox' = isSystem ? 'system' : 'sandbox';

  // Default HTTP port: 80 in Linux system mode; 3000 in local/preview sandbox unless PORT is set
  const defaultHttpPort = mode === 'system' ? 80 : 3000;
  const port = Number(process.env.PORT || defaultHttpPort);
  const httpsPort = Number(process.env.HTTPS_PORT || 443);
  const tlsEnabledEnv =
    process.env.TLS_ENABLED === 'true'
      ? true
      : process.env.TLS_ENABLED === 'false'
        ? false
        : null;

  const smbConfPath =
    mode === 'system'
      ? path.resolve(systemConf)
      : path.join(dataDir, 'samba', 'smb.conf');

  const shareRootPath =
    mode === 'system'
      ? path.resolve((process.env.SAMBA_SHARE_ROOTS || '/srv/samba').split(',')[0].trim())
      : path.join(dataDir, 'samba', 'shares');

  const logDirPath =
    mode === 'system'
      ? path.resolve(process.env.SAMBA_LOG_DIR || '/var/log/samba')
      : path.join(dataDir, 'samba', 'logs');

  // Ensure local directories exist
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o750 });
  fs.mkdirSync(tlsDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(backupTempDir, { recursive: true, mode: 0o700 });
  if (mode === 'sandbox') {
    fs.mkdirSync(path.dirname(smbConfPath), { recursive: true, mode: 0o750 });
    fs.mkdirSync(shareRootPath, { recursive: true, mode: 0o755 });
    fs.mkdirSync(logDirPath, { recursive: true, mode: 0o750 });
  }

  const sessionSecret =
    process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length >= 16
      ? process.env.SESSION_SECRET.trim()
      : crypto.randomBytes(32).toString('hex');

  const envBackupKey = (process.env.BACKUP_ENCRYPTION_KEY || '').trim();
  const hasBackupEncryptionKeyEnv = envBackupKey.length >= 16;
  const backupEncryptionKey = hasBackupEncryptionKeyEnv ? envBackupKey : sessionSecret;

  const rawBindHost = (process.env.BIND_HOST || '').trim();
  const bindHost = rawBindHost && net.isIP(rawBindHost) !== 0 ? rawBindHost : '0.0.0.0';
  if (rawBindHost && bindHost === '0.0.0.0' && rawBindHost !== '0.0.0.0') {
    console.warn(
      `[SambaGuard] BIND_HOST inválido ("${rawBindHost}"). Utilizando fallback seguro 0.0.0.0.`
    );
  }

  const rawTrustProxy = (process.env.TRUST_PROXY || '').trim().toLowerCase();
  const trustProxy = rawTrustProxy === 'true' || rawTrustProxy === '1';

  return {
    port,
    httpsPort,
    bindHost,
    trustProxy,
    tlsEnabledEnv,
    mode,
    dataDir,
    tlsDir,
    backupDir,
    backupTempDir,
    smbConfPath,
    shareRootPath,
    logDirPath,
    sessionSecret,
    backupEncryptionKey,
    hasBackupEncryptionKeyEnv,
    adminUsernameEnv: (process.env.ADMIN_USERNAME || 'admin').trim(),
    adminPasswordEnv: (process.env.ADMIN_PASSWORD || '').trim(),
    mdnsHostnameEnv: (process.env.APP_MDNS_HOSTNAME || '').trim(),
  };
}

export const serverConfig = loadConfig();
