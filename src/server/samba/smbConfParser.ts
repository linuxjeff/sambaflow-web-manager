import fs from 'node:fs';
import path from 'node:path';
import type { SambaGlobalConfig, SambaShare } from '../../shared/types.ts';
import { serverConfig } from '../config.ts';

const SHARE_NAME_RE = /^[a-zA-Z0-9._-]{1,48}$/;
const OCTAL_MASK_RE = /^[0-7]{4}$/;
const RESERVED_SHARES = new Set(['global', 'homes', 'printers', 'print$', 'ipc$']);

export function validateShareName(name: string): string | null {
  const trimmed = name.trim();
  if (!SHARE_NAME_RE.test(trimmed)) {
    return 'Nome do compartilhamento deve conter apenas letras, números, ".", "_" ou "-" (1–48 caracteres).';
  }
  if (RESERVED_SHARES.has(trimmed.toLowerCase())) {
    return `O nome "${trimmed}" é reservado pelo Samba.`;
  }
  return null;
}

export function validateOctalMask(mask: string): boolean {
  return OCTAL_MASK_RE.test(mask.trim());
}

export function sanitizeSmbPrincipal(principal: string): string | null {
  const cleaned = principal.trim();
  if (!/^@?[a-zA-Z0-9._-]{1,48}$/.test(cleaned)) {
    return null;
  }
  return cleaned;
}

export function sanitizePrincipalList(list: unknown): string[] {
  if (!Array.isArray(list)) return [];
  const result = new Set<string>();
  for (const item of list) {
    if (typeof item === 'string') {
      const valid = sanitizeSmbPrincipal(item);
      if (valid) result.add(valid);
    }
  }
  return Array.from(result);
}

export function serializeSmbConf(
  globalConfig: SambaGlobalConfig,
  shares: SambaShare[]
): string {
  const lines: string[] = [
    '# Gerado automaticamente pelo SambaGuard',
    '# Compatível com Samba 4.19+ (Debian 13 Trixie / Ubuntu 26.04 LTS)',
    `# Última sincronização: ${new Date().toISOString()}`,
    '',
    '[global]',
    `   workgroup = ${globalConfig.workgroup}`,
    `   server string = ${globalConfig.serverString}`,
    `   server role = ${globalConfig.serverRole}`,
    `   server min protocol = ${globalConfig.minProtocol}`,
    `   server max protocol = ${globalConfig.maxProtocol}`,
    `   log file = ${path.join(serverConfig.logDirPath, 'log.%m')}`,
    `   max log size = ${globalConfig.maxLogSize}`,
    `   log level = ${globalConfig.logLevel}`,
    '   logging = file',
    `   map to guest = ${globalConfig.mapToGuest}`,
    `   usershare allow guests = ${globalConfig.usershareAllowGuests ? 'yes' : 'no'}`,
    '   obey pam restrictions = no',
    '   unix password sync = no',
    '   pam password change = no',
    '   passdb backend = tdbsam',
    '   ntlm auth = ntlmv2-only',
    '   multicast dns register = yes',
    '   smb encrypt = desired',
    '',
  ];

  for (const share of shares) {
    if (!share.enabled) {
      lines.push(`# [${share.name}] (desabilitado via SambaGuard)`);
      lines.push('');
      continue;
    }

    lines.push(`[${share.name}]`);
    if (share.comment) {
      lines.push(`   comment = ${share.comment.replace(/[\r\n]+/g, ' ')}`);
    }
    lines.push(`   path = ${share.path}`);
    lines.push(`   browseable = ${share.browseable ? 'yes' : 'no'}`);
    lines.push(`   read only = ${share.readOnly ? 'yes' : 'no'}`);
    lines.push(`   guest ok = ${share.guestOk ? 'yes' : 'no'}`);
    if (share.validUsers.length > 0) {
      lines.push(`   valid users = ${share.validUsers.join(', ')}`);
    }
    if (share.writeList.length > 0) {
      lines.push(`   write list = ${share.writeList.join(', ')}`);
    }
    if (share.readList.length > 0) {
      lines.push(`   read list = ${share.readList.join(', ')}`);
    }
    if (share.adminUsers.length > 0) {
      lines.push(`   admin users = ${share.adminUsers.join(', ')}`);
    }
    lines.push(`   create mask = ${share.createMask}`);
    lines.push(`   directory mask = ${share.directoryMask}`);
    if (share.forceGroup) {
      lines.push(`   force group = ${share.forceGroup}`);
    }
    lines.push(`   inherit acls = ${share.inheritAcls ? 'yes' : 'no'}`);

    if (share.vfsObjects.length > 0) {
      lines.push(`   vfs objects = ${share.vfsObjects.join(' ')}`);
      if (share.vfsObjects.includes('acl_xattr')) {
        lines.push('   map acl inherit = yes');
      }
      if (share.vfsObjects.includes('full_audit')) {
        lines.push('   full_audit:prefix = %u|%I|%S');
        lines.push('   full_audit:success = connect openat mkdirat unlinkat renameat');
        lines.push('   full_audit:failure = connect openat');
        lines.push('   full_audit:facility = LOCAL7');
        lines.push('   full_audit:priority = NOTICE');
      }
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function writeSmbConf(globalConfig: SambaGlobalConfig, shares: SambaShare[]): string {
  const content = serializeSmbConf(globalConfig, shares);
  fs.mkdirSync(path.dirname(serverConfig.smbConfPath), { recursive: true, mode: 0o755 });
  const tmpPath = `${serverConfig.smbConfPath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, content, { encoding: 'utf-8', mode: 0o644 });
  fs.renameSync(tmpPath, serverConfig.smbConfPath);
  return content;
}
