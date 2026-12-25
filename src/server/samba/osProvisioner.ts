import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import { promisify } from 'node:util';
import type { SambaShare } from '../../shared/types.ts';
import { serverConfig } from '../config.ts';
import { logEngine } from './logWatcher.ts';

const execFileAsync = promisify(execFile);

const SYSHELPER_PATH = '/usr/lib/sambaguard-web/sambaguard-syshelper';
const UNIX_NAME_RE = /^[a-z_][a-z0-9._-]{1,31}$/;
const MDNS_NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export interface ProvisionResult {
  ok: boolean;
  warning?: string;
}

export function validateMdnsName(raw: string): { valid: boolean; value: string; error?: string } {
  const cleaned = raw.trim().toLowerCase().replace(/\.local$/i, '');
  if (cleaned.length < 2 || cleaned.length > 63 || !MDNS_NAME_RE.test(cleaned)) {
    return {
      valid: false,
      value: cleaned,
      error:
        'Nome mDNS deve ter entre 2 e 63 caracteres usando apenas letras minúsculas, números e hífen (sem começar ou terminar com hífen).',
    };
  }
  return { valid: true, value: cleaned };
}

export function validateWebPort(raw: unknown): { valid: boolean; value: number; error?: string } {
  const num = Number(raw);
  if (!Number.isInteger(num)) {
    return { valid: false, value: 3000, error: 'A porta deve ser um número inteiro.' };
  }
  const allowed = num === 80 || num === 443 || (num >= 1024 && num <= 65535);
  if (!allowed) {
    return {
      valid: false,
      value: num,
      error: 'Escolha a porta 80, 443 ou uma porta entre 1024 e 65535.',
    };
  }
  return { valid: true, value: num };
}

function runSysHelper(args: string[], stdinSecret?: string): Promise<void> {
  return new Promise((resolve, reject) => {
    if (!fs.existsSync(SYSHELPER_PATH)) {
      reject(new Error(`Helper do sistema não encontrado em ${SYSHELPER_PATH}.`));
      return;
    }

    const child = spawn('sudo', ['-n', SYSHELPER_PATH, ...args], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: {
        PATH: '/usr/sbin:/usr/bin:/sbin:/bin',
        SAMBA_SHARE_ROOTS: serverConfig.shareRootPath,
      },
    });

    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error('Tempo limite excedido ao executar o helper do sistema.'));
    }, 15_000);

    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf-8');
    });

    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (code === 0) {
        resolve();
      } else {
        const cleaned = stderr.trim().replace(/\s+/g, ' ').slice(0, 260);
        reject(new Error(cleaned || `Helper encerrou com código ${code}.`));
      }
    });

    if (stdinSecret !== undefined) {
      child.stdin.write(`${stdinSecret}\n`);
    }
    child.stdin.end();
  });
}

function recordProvisionWarning(action: string, actor: string | undefined, detail: string): string {
  logEngine.record({
    source: 'smbd',
    level: 'warn',
    username: actor,
    action,
    message: detail,
  });
  return detail;
}

export async function provisionOsGroup(
  groupName: string,
  actor?: string
): Promise<ProvisionResult> {
  if (serverConfig.mode !== 'system') return { ok: true };
  if (!UNIX_NAME_RE.test(groupName)) {
    return { ok: false, warning: `Nome de grupo inválido para o Linux: ${groupName}` };
  }
  try {
    await runSysHelper(['ensure-group', groupName]);
    return { ok: true };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Erro desconhecido';
    return {
      ok: false,
      warning: recordProvisionWarning(
        'os.group_sync_warning',
        actor,
        `Grupo "@${groupName}" salvo no painel, mas não foi possível sincronizá-lo no Linux (${msg}).`
      ),
    };
  }
}

export async function provisionOsSambaUser(params: {
  username: string;
  enabled: boolean;
  groups: string[];
  password?: string;
  actor?: string;
}): Promise<ProvisionResult> {
  if (serverConfig.mode !== 'system') return { ok: true };
  if (!UNIX_NAME_RE.test(params.username)) {
    return { ok: false, warning: `Usuário inválido para o Linux/Samba: ${params.username}` };
  }

  const safeGroups = params.groups.filter((g) => UNIX_NAME_RE.test(g));
  const groupsCsv = safeGroups.length > 0 ? safeGroups.join(',') : 'sambashare';
  const hasPassword = Boolean(params.password && params.password.length > 0);

  try {
    await runSysHelper(
      ['sync-user', params.username, params.enabled ? '1' : '0', groupsCsv, hasPassword ? '1' : '0'],
      hasPassword ? params.password : undefined
    );
    return { ok: true };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Erro desconhecido';
    return {
      ok: false,
      warning: recordProvisionWarning(
        'os.samba_user_sync_warning',
        params.actor,
        `Usuário "${params.username}" salvo no painel, mas a sincronização Linux/smbpasswd falhou (${msg}).`
      ),
    };
  }
}

export async function syncOsSambaPassword(
  username: string,
  newPassword: string,
  actor?: string
): Promise<ProvisionResult> {
  if (serverConfig.mode !== 'system') return { ok: true };
  if (!UNIX_NAME_RE.test(username) || !newPassword) {
    return { ok: true };
  }

  try {
    await runSysHelper(['set-password', username], newPassword);
    return { ok: true };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Erro desconhecido';
    return {
      ok: false,
      warning: recordProvisionWarning(
        'os.samba_password_sync_warning',
        actor,
        `Senha Web atualizada para "${username}", mas não foi possível atualizar o smbpasswd do Linux (${msg}).`
      ),
    };
  }
}

export async function deleteOsSambaUser(
  username: string,
  actor?: string
): Promise<ProvisionResult> {
  if (serverConfig.mode !== 'system') return { ok: true };
  if (!UNIX_NAME_RE.test(username)) return { ok: true };

  try {
    await runSysHelper(['delete-user', username]);
    return { ok: true };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Erro desconhecido';
    return {
      ok: false,
      warning: recordProvisionWarning(
        'os.samba_user_delete_warning',
        actor,
        `Conta "${username}" removida do painel, mas não foi possível removê-la do smbpasswd (${msg}).`
      ),
    };
  }
}

export async function syncOsShareDirectory(
  share: SambaShare,
  actor?: string
): Promise<ProvisionResult> {
  if (serverConfig.mode !== 'system') return { ok: true };

  const writeSet = new Set<string>([...share.writeList, ...share.adminUsers]);
  if (!share.readOnly && share.writeList.length === 0) {
    for (const principal of share.validUsers) {
      if (!share.readList.includes(principal)) {
        writeSet.add(principal);
      }
    }
  }

  const readSet = new Set<string>();
  for (const principal of [...share.readList, ...share.validUsers]) {
    if (!writeSet.has(principal)) {
      readSet.add(principal);
    }
  }

  const filterPrincipal = (p: string): boolean => {
    const stripped = p.startsWith('@') ? p.slice(1) : p;
    return UNIX_NAME_RE.test(stripped);
  };

  const readCsv = Array.from(readSet).filter(filterPrincipal).join(',');
  const writeCsv = Array.from(writeSet).filter(filterPrincipal).join(',');
  const forceGroup = share.forceGroup && UNIX_NAME_RE.test(share.forceGroup) ? share.forceGroup : '';

  try {
    await runSysHelper(['sync-share-dir', share.path, forceGroup, readCsv, writeCsv]);
    return { ok: true };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Erro desconhecido';
    return {
      ok: false,
      warning: recordProvisionWarning(
        'os.share_acl_warning',
        actor,
        `Compartilhamento [${share.name}] salvo, mas as permissões POSIX/ACL em ${share.path} não puderam ser aplicadas (${msg}).`
      ),
    };
  }
}

export async function applyOsDirectoryPermissions(
  targetPath: string,
  modeOctal: string,
  owner: string,
  group: string,
  actor?: string
): Promise<ProvisionResult> {
  if (serverConfig.mode !== 'system') return { ok: true };
  if (!/^[0-7]{4}$/.test(modeOctal)) {
    return { ok: false, warning: `Modo octal inválido: ${modeOctal}` };
  }
  if (!UNIX_NAME_RE.test(owner) || !UNIX_NAME_RE.test(group)) {
    return { ok: false, warning: `Proprietário ou grupo POSIX inválido: ${owner}:${group}` };
  }

  try {
    await runSysHelper(['chmod-chown', targetPath, modeOctal, owner, group]);
    return { ok: true };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Erro desconhecido';
    return {
      ok: false,
      warning: recordProvisionWarning(
        'os.directory_chmod_warning',
        actor,
        `Não foi possível aplicar permissões POSIX (${modeOctal}, ${owner}:${group}) em ${targetPath}: ${msg}`
      ),
    };
  }
}

export async function reloadSmbdService(
  actor?: string,
  closeShareNames?: string[]
): Promise<ProvisionResult> {
  if (serverConfig.mode !== 'system') return { ok: true };
  try {
    const safeShares = (closeShareNames ?? []).filter((s) => /^[a-zA-Z0-9._-]{1,48}$/.test(s));
    const args = safeShares.length > 0 ? ['reload-smbd', safeShares.join(',')] : ['reload-smbd'];
    await runSysHelper(args);
    return { ok: true };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Erro desconhecido';
    return {
      ok: false,
      warning: recordProvisionWarning(
        'os.smbd_reload_warning',
        actor,
        `Alterações salvas, mas o recarregamento automático do smbd falhou (${msg}).`
      ),
    };
  }
}

export async function applyOsSystemSettings(
  mdnsName: string,
  webPort: number,
  httpsPort: number,
  tlsEnabled: boolean,
  actor?: string
): Promise<ProvisionResult> {
  if (serverConfig.mode !== 'system') return { ok: true };
  try {
    await runSysHelper([
      'apply-system-settings',
      mdnsName,
      String(webPort),
      String(httpsPort),
      tlsEnabled ? '1' : '0',
    ]);
    return { ok: true };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Erro desconhecido';
    return {
      ok: false,
      warning: recordProvisionWarning(
        'os.system_settings_warning',
        actor,
        `Configurações salvas no banco do painel, mas a aplicação no Linux retornou aviso (${msg}).`
      ),
    };
  }
}

export async function schedulePanelRestart(actor?: string): Promise<ProvisionResult> {
  if (serverConfig.mode !== 'system') {
    return {
      ok: true,
      warning: 'Ambiente em modo sandbox: o reinício automático do systemd ocorre apenas no servidor Linux instalado.',
    };
  }
  try {
    await runSysHelper(['restart-panel']);
    return { ok: true };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Erro desconhecido';
    return {
      ok: false,
      warning: recordProvisionWarning(
        'os.panel_restart_warning',
        actor,
        `Não foi possível agendar o reinício automático do serviço sambaguard-web (${msg}).`
      ),
    };
  }
}

export async function exportOsSambaPassdb(
  destFilePath: string,
  actor?: string
): Promise<ProvisionResult & { exported: boolean }> {
  if (serverConfig.mode !== 'system') {
    return { ok: true, exported: false };
  }
  try {
    await runSysHelper(['export-samba-passdb', destFilePath]);
    return { ok: true, exported: fs.existsSync(destFilePath) };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Erro desconhecido';
    return {
      ok: false,
      exported: false,
      warning: recordProvisionWarning(
        'os.passdb_export_warning',
        actor,
        `Não foi possível exportar o banco de senhas Samba (pdbedit): ${msg}`
      ),
    };
  }
}

export async function importOsSambaPassdb(
  srcFilePath: string,
  actor?: string
): Promise<ProvisionResult & { imported: boolean }> {
  if (serverConfig.mode !== 'system') {
    return { ok: true, imported: false };
  }
  try {
    await runSysHelper(['import-samba-passdb', srcFilePath]);
    return { ok: true, imported: true };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Erro desconhecido';
    return {
      ok: false,
      imported: false,
      warning: recordProvisionWarning(
        'os.passdb_import_warning',
        actor,
        `Não foi possível importar as senhas SMB (pdbedit): ${msg}`
      ),
    };
  }
}

export async function detectAvahiStatus(): Promise<{ installed: boolean; active: boolean }> {
  if (serverConfig.mode !== 'system') {
    return { installed: true, active: true };
  }

  const installed = fs.existsSync('/etc/avahi/services') || fs.existsSync('/usr/sbin/avahi-daemon');
  if (!installed) {
    return { installed: false, active: false };
  }

  try {
    const { stdout } = await execFileAsync('systemctl', ['is-active', 'avahi-daemon']);
    return { installed: true, active: stdout.trim() === 'active' };
  } catch {
    return { installed: true, active: false };
  }
}
