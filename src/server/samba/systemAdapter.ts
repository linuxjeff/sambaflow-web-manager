import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import { promisify } from 'node:util';
import type { ServiceStatus, SystemOverview } from '../../shared/types.ts';
import { getActiveSessionCount } from '../auth/session.ts';
import { serverConfig } from '../config.ts';
import { stateStore } from '../db/store.ts';
import { mdnsService } from '../network/mdnsService.ts';
import { logEngine } from './logWatcher.ts';
import {
  provisionOsGroup,
  reloadSmbdService,
  syncOsShareDirectory,
} from './osProvisioner.ts';
import {
  getEffectiveSmbShares,
  isShareCurrentlyActive,
} from './delegationManager.ts';
import { serializeSmbConf, writeSmbConf } from './smbConfParser.ts';

const execFileAsync = promisify(execFile);

const ALLOWED_SERVICES = new Set(['smbd', 'nmbd']);
const ALLOWED_ACTIONS = new Set(['reload', 'restart', 'start', 'stop']);

interface SandboxDaemonState {
  smbd: { active: boolean; startedAt: number; pid: number };
  nmbd: { active: boolean; startedAt: number; pid: number };
}

const sandboxDaemons: SandboxDaemonState = {
  smbd: { active: true, startedAt: Date.now() - 420_000, pid: process.pid + 11 },
  nmbd: { active: true, startedAt: Date.now() - 420_000, pid: process.pid + 12 },
};

let cachedOsPrettyName: string | null = null;
let cachedSambaVersion: { value: string; expiresAt: number } | null = null;
let cachedOverview: { value: SystemOverview; expiresAt: number } | null = null;

const SAMBA_VERSION_TTL_MS = 5 * 60 * 1000;
const OVERVIEW_CACHE_TTL_MS = 2_000;

function readOsPrettyName(): string {
  if (cachedOsPrettyName) return cachedOsPrettyName;
  try {
    const content = fs.readFileSync('/etc/os-release', 'utf-8');
    const match = content.match(/^PRETTY_NAME="?(.*?)"?$/m);
    if (match?.[1]) {
      cachedOsPrettyName = match[1];
      return cachedOsPrettyName;
    }
  } catch {
    // Fallback
  }
  cachedOsPrettyName = `${os.type()} ${os.release()}`;
  return cachedOsPrettyName;
}

async function detectSambaVersion(): Promise<string> {
  const now = Date.now();
  if (cachedSambaVersion && cachedSambaVersion.expiresAt > now) {
    return cachedSambaVersion.value;
  }
  let version = 'Samba 4.21.x (Perfil alvo Debian 13 / Ubuntu 26.04)';
  if (serverConfig.mode === 'system') {
    try {
      const { stdout } = await execFileAsync('smbd', ['-V'], { timeout: 5_000 });
      version = stdout.trim() || 'Samba 4.21 (Debian/Ubuntu)';
    } catch {
      version = 'Samba 4.21 (Debian/Ubuntu)';
    }
  }
  cachedSambaVersion = { value: version, expiresAt: now + SAMBA_VERSION_TTL_MS };
  return version;
}

function readProcessRssMb(pid: number): number {
  if (!Number.isInteger(pid) || pid <= 0) return 0;
  try {
    const statm = fs.readFileSync(`/proc/${pid}/statm`, 'utf-8').trim().split(/\s+/);
    const residentPages = Number(statm[1] || 0);
    if (Number.isFinite(residentPages) && residentPages > 0) {
      return Number(((residentPages * 4096) / (1024 * 1024)).toFixed(1));
    }
  } catch {
    // Ignore when /proc is restricted
  }
  return 0;
}

async function querySystemdService(name: 'smbd' | 'nmbd'): Promise<ServiceStatus> {
  if (serverConfig.mode === 'system') {
    try {
      const { stdout } = await execFileAsync(
        'systemctl',
        ['show', '-p', 'ActiveState', '-p', 'MainPID', '-p', 'MemoryCurrent', '--', name],
        { timeout: 5_000 }
      );
      const props = new Map<string, string>();
      for (const line of stdout.split('\n')) {
        const eq = line.indexOf('=');
        if (eq > 0) {
          props.set(line.slice(0, eq).trim(), line.slice(eq + 1).trim());
        }
      }
      const active = props.get('ActiveState') === 'active';
      const pid = Number(props.get('MainPID') || 0) || 0;
      const memBytes = Number(props.get('MemoryCurrent') || 0);
      let memoryMb = 0;
      if (active) {
        if (Number.isFinite(memBytes) && memBytes > 0 && memBytes < Number.MAX_SAFE_INTEGER) {
          memoryMb = Number((memBytes / (1024 * 1024)).toFixed(1));
        } else {
          memoryMb = readProcessRssMb(pid);
        }
      }
      return {
        name,
        active,
        state: active ? 'active' : 'stopped',
        pid,
        uptimeSeconds: active ? Math.floor(os.uptime()) : 0,
        memoryMb,
      };
    } catch {
      return {
        name,
        active: false,
        state: 'stopped',
        pid: 0,
        uptimeSeconds: 0,
        memoryMb: 0,
      };
    }
  }

  const daemon = sandboxDaemons[name];
  return {
    name,
    active: daemon.active,
    state: daemon.active ? 'active' : 'stopped',
    pid: daemon.active ? daemon.pid : 0,
    uptimeSeconds: daemon.active ? Math.floor((Date.now() - daemon.startedAt) / 1000) : 0,
    memoryMb: daemon.active ? (name === 'smbd' ? 28.4 : 11.2) : 0,
  };
}

export async function getSystemOverview(): Promise<SystemOverview> {
  const now = Date.now();
  if (cachedOverview && cachedOverview.expiresAt > now) {
    return cachedOverview.value;
  }

  const state = stateStore.get();
  const [smbd, nmbd, sambaVersion] = await Promise.all([
    querySystemdService('smbd'),
    querySystemdService('nmbd'),
    detectSambaVersion(),
  ]);

  const panelMemMb = Number((process.memoryUsage().rss / (1024 * 1024)).toFixed(1));
  const panelService: ServiceStatus = {
    name: 'sambaguard-web',
    active: true,
    state: 'active',
    pid: process.pid,
    uptimeSeconds: Math.floor(process.uptime()),
    memoryMb: panelMemMb,
  };

  const overview: SystemOverview = {
    mode: serverConfig.mode,
    hostname: os.hostname(),
    osPrettyName: readOsPrettyName(),
    kernel: os.release(),
    arch: os.arch(),
    sambaVersion,
    smbConfPath: serverConfig.smbConfPath,
    shareRootPath: serverConfig.shareRootPath,
    logDirPath: serverConfig.logDirPath,
    uptimeSeconds: Math.floor(os.uptime()),
    services: [smbd, nmbd, panelService],
    mdns: mdnsService.getStatus(),
    counts: {
      shares: state.shares.length,
      activeShares: state.shares.filter((s) => isShareCurrentlyActive(s)).length,
      sambaUsers: state.sambaUsers.length,
      sambaGroups: state.sambaGroups.length,
      panelUsers: state.panelUsers.length,
      activeSessions: getActiveSessionCount(),
    },
  };

  cachedOverview = { value: overview, expiresAt: now + OVERVIEW_CACHE_TTL_MS };
  return overview;
}

export async function validateAndSyncSmbConf(actorUsername: string): Promise<{
  valid: boolean;
  output: string;
  configText: string;
}> {
  const state = stateStore.get();
  const effectiveShares = getEffectiveSmbShares(state);
  const configText = writeSmbConf(state.globalConfig, effectiveShares);

  if (serverConfig.mode === 'system') {
    for (const grp of state.sambaGroups) {
      await provisionOsGroup(grp.name, actorUsername);
    }
    for (const share of effectiveShares) {
      if (share.enabled) {
        await syncOsShareDirectory(share, actorUsername);
      }
    }
    try {
      const { stdout, stderr } = await execFileAsync('testparm', ['-s', serverConfig.smbConfPath]);
      await reloadSmbdService(actorUsername);
      logEngine.record({
        source: 'audit',
        level: 'audit',
        username: actorUsername,
        action: 'smbconf.validated',
        message: `Configuração ${serverConfig.smbConfPath} validada via testparm e recarregada no smbd sem erros.`,
      });
      return {
        valid: true,
        output: stdout || stderr || 'Loaded services file OK.',
        configText,
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Falha na validação testparm.';
      logEngine.record({
        source: 'smbd',
        level: 'error',
        username: actorUsername,
        action: 'smbconf.validation_failed',
        message,
      });
      return { valid: false, output: message, configText };
    }
  }

  // Structural verification for sandbox mode
  const warnings: string[] = [];
  for (const share of state.shares) {
    if (share.enabled && !fs.existsSync(share.path)) {
      warnings.push(`Aviso: diretório "${share.path}" do compartilhamento [${share.name}] não existe no disco.`);
    }
  }

  const output = [
    `Load smb config files from ${serverConfig.smbConfPath}`,
    'Loaded services file OK.',
    `Server role: ROLE_STANDALONE (${state.shares.filter((s) => s.enabled).length} compartilhamentos ativos)`,
    ...warnings,
  ].join('\n');

  logEngine.record({
    source: 'audit',
    level: warnings.length > 0 ? 'warn' : 'audit',
    username: actorUsername,
    action: 'smbconf.synced',
    message: `Arquivo smb.conf sincronizado e verificado (${state.shares.length} compartilhamentos).`,
  });

  return { valid: true, output, configText };
}

export async function controlSambaService(
  serviceName: string,
  action: string,
  actorUsername: string
): Promise<{ ok: boolean; message: string }> {
  if (!ALLOWED_SERVICES.has(serviceName)) {
    throw new Error('Serviço não permitido. Use smbd ou nmbd.');
  }
  if (!ALLOWED_ACTIONS.has(action)) {
    throw new Error('Ação não permitida. Use reload, restart, start ou stop.');
  }

  if (serverConfig.mode === 'system') {
    await execFileAsync('sudo', ['-n', '/usr/bin/systemctl', action, serviceName]);
  } else {
    const key = serviceName as 'smbd' | 'nmbd';
    if (action === 'stop') {
      sandboxDaemons[key].active = false;
    } else {
      sandboxDaemons[key].active = true;
      if (action === 'restart' || action === 'start') {
        sandboxDaemons[key].startedAt = Date.now();
      }
    }
  }

  cachedOverview = null;

  const message = `Ação "${action}" executada no serviço ${serviceName}.service.`;
  logEngine.record({
    source: 'systemd',
    level: action === 'stop' ? 'warn' : 'audit',
    username: actorUsername,
    action: `service.${action}`,
    message,
  });

  return { ok: true, message };
}

export function getCurrentSmbConfPreview(): string {
  const state = stateStore.get();
  return serializeSmbConf(state.globalConfig, getEffectiveSmbShares(state));
}

// Ensure initial smb.conf exists on disk at startup
export function initializeSmbConfOnBoot(): void {
  const state = stateStore.get();
  if (!fs.existsSync(serverConfig.smbConfPath)) {
    writeSmbConf(state.globalConfig, getEffectiveSmbShares(state));
  }
}
