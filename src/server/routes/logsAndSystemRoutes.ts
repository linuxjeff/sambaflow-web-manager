import os from 'node:os';
import { Router } from 'express';
import type { ConnectionGuideInfo, SystemSettings } from '../../shared/types.ts';
import { type AuthedRequest, requireAuth, requirePermission } from '../auth/session.ts';
import { serverConfig } from '../config.ts';
import { stateStore } from '../db/store.ts';
import { logEngine } from '../samba/logWatcher.ts';
import {
  applyOsSystemSettings,
  detectAvahiStatus,
  schedulePanelRestart,
  validateMdnsName,
  validateWebPort,
} from '../samba/osProvisioner.ts';
import {
  controlSambaService,
  getCurrentSmbConfPreview,
  getSystemOverview,
} from '../samba/systemAdapter.ts';
import { resolveUserShareAccess } from './filesRoutes.ts';

export const logsAndSystemRouter = Router();

logsAndSystemRouter.use(requireAuth);

function detectServerLanIps(): string[] {
  const ips: string[] = [];
  const interfaces = os.networkInterfaces();
  for (const entries of Object.values(interfaces)) {
    for (const addr of entries ?? []) {
      if (addr.family === 'IPv4' && !addr.internal && !addr.address.startsWith('169.254.')) {
        ips.push(addr.address);
      }
    }
  }
  return Array.from(new Set(ips));
}

async function buildSystemSettingsResponse(): Promise<SystemSettings> {
  const state = stateStore.get();
  const avahi = await detectAvahiStatus();
  return {
    mdnsName: state.systemSettings.mdnsName,
    webPort: state.systemSettings.webPort,
    activePort: serverConfig.port,
    restartRequired: state.systemSettings.webPort !== serverConfig.port,
    avahiInstalled: avahi.installed,
    avahiActive: avahi.active,
    mode: serverConfig.mode,
    updatedAt: state.systemSettings.updatedAt,
  };
}

logsAndSystemRouter.get('/system/overview', async (_req, res) => {
  try {
    const overview = await getSystemOverview();
    res.json(overview);
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Erro ao coletar telemetria do sistema.',
    });
  }
});

logsAndSystemRouter.get('/system/connection-info', (req: AuthedRequest, res) => {
  const user = req.user!;
  const state = stateStore.get();
  const mdnsName = state.systemSettings.mdnsName || 'sambaguard';

  const authorizedShares: ConnectionGuideInfo['shares'] = [];
  for (const share of state.shares) {
    const access = resolveUserShareAccess(user, share, state.sambaUsers, state.sambaGroups);
    if (access !== 'none') {
      authorizedShares.push({
        id: share.id,
        name: share.name,
        comment: share.comment,
        access,
      });
    }
  }

  const info: ConnectionGuideInfo = {
    mdnsName,
    mdnsHost: `${mdnsName}.local`,
    workgroup: state.globalConfig.workgroup || 'WORKGROUP',
    webPort: serverConfig.port,
    serverLanIps: detectServerLanIps(),
    username: user.username,
    shares: authorizedShares,
  };

  res.json({ info });
});

logsAndSystemRouter.get(
  '/system/settings',
  requirePermission('service:control'),
  async (_req, res) => {
    try {
      const settings = await buildSystemSettingsResponse();
      res.json({ settings });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Erro ao carregar configurações do sistema.',
      });
    }
  }
);

logsAndSystemRouter.put(
  '/system/settings',
  requirePermission('service:control'),
  async (req: AuthedRequest, res) => {
    const mdnsCheck = validateMdnsName(String(req.body?.mdnsName ?? ''));
    if (!mdnsCheck.valid) {
      res.status(400).json({ error: mdnsCheck.error });
      return;
    }

    const portCheck = validateWebPort(req.body?.webPort);
    if (!portCheck.valid) {
      res.status(400).json({ error: portCheck.error });
      return;
    }

    const now = new Date().toISOString();
    stateStore.update((draft) => {
      draft.systemSettings = {
        mdnsName: mdnsCheck.value,
        webPort: portCheck.value,
        updatedAt: now,
      };
    });

    const applyRes = await applyOsSystemSettings(
      mdnsCheck.value,
      portCheck.value,
      req.user?.username
    );

    logEngine.record({
      source: 'systemd',
      level: 'audit',
      username: req.user?.username,
      action: 'system.settings_updated',
      message: `Configurações do sistema atualizadas: mDNS="${mdnsCheck.value}.local", porta Web=${portCheck.value}.`,
    });

    const settings = await buildSystemSettingsResponse();
    res.json({ settings, warning: applyRes.warning });
  }
);

logsAndSystemRouter.post(
  '/system/restart',
  requirePermission('service:control'),
  async (req: AuthedRequest, res) => {
    const state = stateStore.get();
    const restartRes = await schedulePanelRestart(req.user?.username);

    logEngine.record({
      source: 'systemd',
      level: 'audit',
      username: req.user?.username,
      action: 'system.panel_restart_requested',
      message: `Reinício do serviço sambaguard-web solicitado (porta alvo: ${state.systemSettings.webPort}).`,
    });

    res.json({
      ok: restartRes.ok,
      targetPort: state.systemSettings.webPort,
      mdnsName: state.systemSettings.mdnsName,
      warning: restartRes.warning,
    });
  }
);

logsAndSystemRouter.post(
  '/system/service/:name/:action',
  requirePermission('service:control'),
  async (req: AuthedRequest, res) => {
    try {
      const { name, action } = req.params;
      const result = await controlSambaService(name, action, req.user!.username);
      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Falha ao controlar serviço Samba.',
      });
    }
  }
);

logsAndSystemRouter.get('/logs', requirePermission('logs:read'), (req, res) => {
  const limit = Number(req.query.limit || 200);
  const source = typeof req.query.source === 'string' ? req.query.source : 'all';
  const level = typeof req.query.level === 'string' ? req.query.level : 'all';
  const search = typeof req.query.search === 'string' ? req.query.search : '';

  const entries = logEngine.getRecent({ limit, source, level, search });
  res.json({ entries });
});

logsAndSystemRouter.get('/logs/export', requirePermission('logs:read'), (_req, res) => {
  const entries = logEngine.getRecent({ limit: 500 });
  const lines = entries.map(
    (e) =>
      `${e.timestamp} [${e.source.toUpperCase()}] [${e.level.toUpperCase()}] ${e.action}${e.username ? ` user=${e.username}` : ''}${e.share ? ` share=${e.share}` : ''} — ${e.message}`
  );
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="sambaguard-logs.log"');
  res.send(lines.join('\n'));
});

logsAndSystemRouter.get('/config/smb-conf/download', requirePermission('config:export'), (_req, res) => {
  const content = getCurrentSmbConfPreview();
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="smb.conf"');
  res.send(content);
});
