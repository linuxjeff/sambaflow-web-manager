import os from 'node:os';
import { Router, type Response } from 'express';
import {
  DEFAULT_LOG_RETENTION_DAYS,
  MAX_LOG_RETENTION_DAYS,
  MIN_LOG_RETENTION_DAYS,
  type ConnectionGuideInfo,
  type LogViewMode,
  type SystemSettings,
} from '../../shared/types.ts';
import {
  formatDetailedLogExportLine,
  formatSimpleLogExportLine,
} from '../../shared/logFormatting.ts';
import { requireReauth } from '../auth/reauth.ts';
import { type AuthedRequest, requireAuth, requirePermission } from '../auth/session.ts';
import { checkSlidingRateLimit } from '../auth/totp.ts';
import { serverConfig } from '../config.ts';
import { createDefaultLogRetentionConfig, stateStore } from '../db/store.ts';
import { mdnsService } from '../network/mdnsService.ts';
import { logEngine } from '../samba/logWatcher.ts';
import {
  applyOsSystemSettings,
  detectAvahiStatus,
  schedulePanelRestart,
  validateMdnsName,
  validateWebPort,
} from '../samba/osProvisioner.ts';
import { isGrantCurrentlyActive } from '../samba/delegationManager.ts';
import {
  controlSambaService,
  getCurrentSmbConfPreview,
  getSystemOverview,
} from '../samba/systemAdapter.ts';
import {
  generateSelfSignedCertificate,
  getRuntimeListenerState,
  getTlsCertificateInfo,
  readPublicCertificatePem,
  removeTlsFiles,
  saveCustomCertificate,
} from '../tls/tlsManager.ts';
import { resolveUserShareAccess } from './filesRoutes.ts';

export const logsAndSystemRouter = Router();

logsAndSystemRouter.use(requireAuth);

const TLS_RATE_WINDOW_MS = 5 * 60 * 1000;
const TLS_MAX_ATTEMPTS = 15;

function enforceTlsRateLimit(req: AuthedRequest, res: Response, action: string): boolean {
  const rate = checkSlidingRateLimit(
    `tls:${action}:${req.user?.id ?? req.ip ?? 'unknown'}`,
    TLS_MAX_ATTEMPTS,
    TLS_RATE_WINDOW_MS
  );
  if (!rate.allowed) {
    res.setHeader('Retry-After', String(rate.retryAfterSeconds));
    res.status(429).json({
      error: `Muitas operações TLS em sequência. Aguarde ${rate.retryAfterSeconds}s e tente novamente.`,
      code: 'RATE_LIMITED',
    });
    return false;
  }
  return true;
}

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
  const tlsInfo = getTlsCertificateInfo(state.systemSettings.tls);
  const runtime = getRuntimeListenerState();
  const targetProtocol: 'http' | 'https' = tlsInfo.enabled ? 'https' : 'http';
  const targetPort = tlsInfo.enabled
    ? state.systemSettings.httpsPort
    : state.systemSettings.webPort;

  return {
    mdnsName: state.systemSettings.mdnsName,
    webPort: state.systemSettings.webPort,
    httpsPort: state.systemSettings.httpsPort,
    tlsEnabled: tlsInfo.enabled,
    activeProtocol: runtime.protocol,
    activePort: runtime.port,
    restartRequired: runtime.protocol !== targetProtocol || runtime.port !== targetPort,
    avahiInstalled: avahi.installed,
    avahiActive: avahi.active,
    mdns: mdnsService.getStatus(),
    mode: serverConfig.mode,
    updatedAt: state.systemSettings.updatedAt,
  };
}

logsAndSystemRouter.get('/system/mdns', (_req, res) => {
  res.json({ mdns: mdnsService.getStatus() });
});

const OVERVIEW_ALLOWED_PERMISSIONS = [
  'shares:read',
  'users:read',
  'logs:read',
  'rbac:manage',
  'directories:browse',
  'service:control',
] as const;

logsAndSystemRouter.get('/system/overview', async (req: AuthedRequest, res) => {
  if (req.user?.twoFactorSetupRequired) {
    res.status(403).json({
      error:
        'A política de segurança exige autenticação em dois fatores (2FA) ativa para administradores. Configure o 2FA para continuar.',
      code: 'TWO_FACTOR_SETUP_REQUIRED',
    });
    return;
  }
  const perms = req.user?.effectivePermissions ?? [];
  const canViewOverview = OVERVIEW_ALLOWED_PERMISSIONS.some((p) => perms.includes(p));
  if (!canViewOverview) {
    res.status(403).json({
      error: 'Permissão insuficiente para visualizar informações operacionais do servidor.',
    });
    return;
  }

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
  const tlsInfo = getTlsCertificateInfo(state.systemSettings.tls);
  const runtime = getRuntimeListenerState();

  const authorizedShares: ConnectionGuideInfo['shares'] = [];
  const seenNames = new Set<string>();
  const nowMs = Date.now();

  for (const share of state.shares) {
    const access = resolveUserShareAccess(user, share, state.sambaUsers, state.sambaGroups);
    if (access !== 'none') {
      seenNames.add(share.name);
      authorizedShares.push({
        id: share.id,
        name: share.name,
        comment: share.comment,
        access,
      });
    }
  }

  for (const grant of state.delegatedShares ?? []) {
    if (grant.targetUsername !== user.username) continue;
    const base = state.shares.find((s) => s.id === grant.baseShareId);
    if (!isGrantCurrentlyActive(grant, base, nowMs)) continue;
    if (seenNames.has(grant.sambaShareName)) continue;
    seenNames.add(grant.sambaShareName);
    authorizedShares.push({
      id: `delegation:${grant.id}`,
      name: grant.sambaShareName,
      comment: `Compartilhado por ${grant.ownerUsername}`,
      access: grant.access,
    });
  }

  const info: ConnectionGuideInfo = {
    mdnsName,
    mdnsHost: `${mdnsName}.local`,
    workgroup: state.globalConfig.workgroup || 'WORKGROUP',
    webPort: runtime.protocol === 'http' ? runtime.port : state.systemSettings.webPort,
    httpsPort: runtime.protocol === 'https' ? runtime.port : state.systemSettings.httpsPort,
    tlsEnabled: tlsInfo.enabled,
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

    const current = stateStore.get().systemSettings;
    const httpPortCheck = validateWebPort(
      req.body?.webPort !== undefined ? req.body.webPort : current.webPort
    );
    if (!httpPortCheck.valid) {
      res.status(400).json({ error: `Porta HTTP inválida: ${httpPortCheck.error}` });
      return;
    }

    const httpsPortCheck = validateWebPort(
      req.body?.httpsPort !== undefined ? req.body.httpsPort : current.httpsPort
    );
    if (!httpsPortCheck.valid) {
      res.status(400).json({ error: `Porta HTTPS inválida: ${httpsPortCheck.error}` });
      return;
    }

    const now = new Date().toISOString();
    stateStore.update((draft) => {
      draft.systemSettings = {
        ...draft.systemSettings,
        mdnsName: mdnsCheck.value,
        webPort: httpPortCheck.value,
        httpsPort: httpsPortCheck.value,
        updatedAt: now,
      };
    });

    const tlsInfo = getTlsCertificateInfo(stateStore.get().systemSettings.tls);
    const applyRes = await applyOsSystemSettings(
      mdnsCheck.value,
      httpPortCheck.value,
      httpsPortCheck.value,
      tlsInfo.enabled,
      req.user?.username
    );

    try {
      await mdnsService.reconfigure({
        hostname: `${mdnsCheck.value}.local`,
      });
    } catch {
      // Keep running even if mDNS transport cannot rebind in restricted env
    }

    logEngine.record({
      source: 'systemd',
      level: 'audit',
      username: req.user?.username,
      action: 'system.settings_updated',
      message: `Configurações do sistema atualizadas: mDNS="${mdnsCheck.value}.local", HTTP=${httpPortCheck.value}, HTTPS=${httpsPortCheck.value}.`,
    });

    const settings = await buildSystemSettingsResponse();
    res.json({ settings, warning: applyRes.warning });
  }
);

logsAndSystemRouter.get(
  '/system/tls',
  requirePermission('service:control'),
  async (_req, res) => {
    try {
      const state = stateStore.get();
      const tls = getTlsCertificateInfo(state.systemSettings.tls);
      const settings = await buildSystemSettingsResponse();
      res.json({ tls, settings });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Erro ao consultar status do certificado HTTPS.',
      });
    }
  }
);

logsAndSystemRouter.post(
  '/system/tls/upload',
  requirePermission('service:control'),
  async (req: AuthedRequest, res) => {
    if (!enforceTlsRateLimit(req, res, 'upload')) return;
    try {
      const certPem = typeof req.body?.certPem === 'string' ? req.body.certPem : '';
      const keyPem = typeof req.body?.keyPem === 'string' ? req.body.keyPem : '';
      const caPem = typeof req.body?.caPem === 'string' ? req.body.caPem : '';

      const meta = saveCustomCertificate(certPem, keyPem, caPem || undefined);
      const now = new Date().toISOString();

      stateStore.update((draft) => {
        draft.systemSettings.tls = {
          enabled: true,
          mode: 'custom',
          updatedAt: now,
        };
        draft.systemSettings.updatedAt = now;
      });

      const current = stateStore.get().systemSettings;
      const applyRes = await applyOsSystemSettings(
        current.mdnsName,
        current.webPort,
        current.httpsPort,
        true,
        req.user?.username
      );

      logEngine.record({
        source: 'systemd',
        level: 'audit',
        username: req.user?.username,
        action: 'tls.custom_certificate_installed',
        message: `Certificado HTTPS personalizado instalado (CN="${meta.commonName || 'n/d'}"). HTTP desativado; HTTPS configurado na porta ${current.httpsPort}.`,
      });

      const tls = getTlsCertificateInfo(current.tls);
      const settings = await buildSystemSettingsResponse();
      res.json({ tls, settings, warning: applyRes.warning });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Falha ao instalar certificado HTTPS.',
      });
    }
  }
);

logsAndSystemRouter.post(
  '/system/tls/self-signed',
  requirePermission('service:control'),
  async (req: AuthedRequest, res) => {
    if (!enforceTlsRateLimit(req, res, 'self-signed')) return;
    try {
      const state = stateStore.get();
      const mdnsName = state.systemSettings.mdnsName || 'sambaguard';
      const commonName =
        typeof req.body?.commonName === 'string' && req.body.commonName.trim()
          ? req.body.commonName.trim()
          : `${mdnsName}.local`;
      const days = req.body?.days !== undefined ? Number(req.body.days) : 825;

      let extraSans: string[] = [];
      if (Array.isArray(req.body?.extraSans)) {
        extraSans = req.body.extraSans.map((s: unknown) => String(s ?? '').trim()).filter(Boolean);
      } else if (typeof req.body?.extraSans === 'string') {
        extraSans = req.body.extraSans
          .split(/[\s,;]+/)
          .map((s: string) => s.trim())
          .filter(Boolean);
      }

      const meta = await generateSelfSignedCertificate({
        commonName,
        mdnsName,
        extraSans,
        days,
      });

      const now = new Date().toISOString();
      stateStore.update((draft) => {
        draft.systemSettings.tls = {
          enabled: true,
          mode: 'self-signed',
          updatedAt: now,
        };
        draft.systemSettings.updatedAt = now;
      });

      const current = stateStore.get().systemSettings;
      const applyRes = await applyOsSystemSettings(
        current.mdnsName,
        current.webPort,
        current.httpsPort,
        true,
        req.user?.username
      );

      logEngine.record({
        source: 'systemd',
        level: 'audit',
        username: req.user?.username,
        action: 'tls.self_signed_generated',
        message: `Certificado HTTPS autoassinado gerado (CN="${meta.commonName || commonName}", validade=${days}d). HTTP desativado; HTTPS configurado na porta ${current.httpsPort}.`,
      });

      const tls = getTlsCertificateInfo(current.tls);
      const settings = await buildSystemSettingsResponse();
      res.json({ tls, settings, warning: applyRes.warning });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Falha ao gerar certificado autoassinado.',
      });
    }
  }
);

logsAndSystemRouter.delete(
  '/system/tls',
  requirePermission('service:control'),
  async (req: AuthedRequest, res) => {
    if (!enforceTlsRateLimit(req, res, 'delete')) return;
    if (!requireReauth(req, res, 'remover certificado HTTPS')) return;
    try {
      removeTlsFiles();
      const now = new Date().toISOString();

      stateStore.update((draft) => {
        draft.systemSettings.tls = {
          enabled: false,
          mode: 'none',
          updatedAt: now,
        };
        draft.systemSettings.updatedAt = now;
      });

      const current = stateStore.get().systemSettings;
      const applyRes = await applyOsSystemSettings(
        current.mdnsName,
        current.webPort,
        current.httpsPort,
        false,
        req.user?.username
      );

      logEngine.record({
        source: 'systemd',
        level: 'audit',
        username: req.user?.username,
        action: 'tls.disabled',
        message: `Certificado HTTPS removido. Painel reconfigurado para HTTP na porta ${current.webPort}.`,
      });

      const tls = getTlsCertificateInfo(current.tls);
      const settings = await buildSystemSettingsResponse();
      res.json({ tls, settings, warning: applyRes.warning });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Falha ao remover certificado HTTPS.',
      });
    }
  }
);

logsAndSystemRouter.get(
  '/system/tls/certificate',
  requirePermission('service:control'),
  (_req, res) => {
    const pem = readPublicCertificatePem();
    if (!pem) {
      res.status(404).json({ error: 'Nenhum certificado HTTPS instalado no momento.' });
      return;
    }
    res.setHeader('Content-Type', 'application/x-x509-ca-cert; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="sambaguard.crt"');
    res.send(pem);
  }
);

logsAndSystemRouter.post(
  '/system/restart',
  requirePermission('service:control'),
  async (req: AuthedRequest, res) => {
    const state = stateStore.get();
    const tlsInfo = getTlsCertificateInfo(state.systemSettings.tls);
    const targetProtocol: 'http' | 'https' = tlsInfo.enabled ? 'https' : 'http';
    const targetPort = tlsInfo.enabled
      ? state.systemSettings.httpsPort
      : state.systemSettings.webPort;

    const restartRes = await schedulePanelRestart(req.user?.username);

    logEngine.record({
      source: 'systemd',
      level: 'audit',
      username: req.user?.username,
      action: 'system.panel_restart_requested',
      message: `Reinício do serviço sambaguard-web solicitado (${targetProtocol.toUpperCase()} na porta ${targetPort}).`,
    });

    res.json({
      ok: restartRes.ok,
      targetProtocol,
      targetPort,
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
  const rawLimit = Number(req.query.limit || 200);
  const limit = Number.isFinite(rawLimit) ? rawLimit : 200;
  const source = typeof req.query.source === 'string' ? req.query.source : 'all';
  const level = typeof req.query.level === 'string' ? req.query.level : 'all';
  const search = typeof req.query.search === 'string' ? req.query.search : '';
  const rawDays = typeof req.query.days === 'string' ? req.query.days.trim().toLowerCase() : '';

  if (rawDays) {
    const daysParam: number | 'all' =
      rawDays === 'all' ? 'all' : Math.max(1, Number.parseInt(rawDays, 10) || DEFAULT_LOG_RETENTION_DAYS);
    const entries = logEngine.queryLogs({
      days: daysParam,
      limit: Math.min(Math.max(limit, 1), 5000),
      source,
      level,
      search,
    });
    res.json({ entries, retentionDays: logEngine.getRetentionDays() });
    return;
  }

  const entries = logEngine.getRecent({ limit, source, level, search });
  res.json({ entries, retentionDays: logEngine.getRetentionDays() });
});

logsAndSystemRouter.get('/logs/settings', requirePermission('logs:read'), (req: AuthedRequest, res) => {
  const state = stateStore.get();
  const settings = state.systemSettings.logRetention ?? createDefaultLogRetentionConfig();
  const perms = req.user?.effectivePermissions ?? [];
  const canConfigure = perms.includes('service:control') || perms.includes('rbac:manage');

  res.json({
    settings,
    stats: logEngine.getStorageStats(),
    canConfigure,
  });
});

logsAndSystemRouter.put('/logs/settings', (req: AuthedRequest, res) => {
  const perms = req.user?.effectivePermissions ?? [];
  if (!perms.includes('service:control') && !perms.includes('rbac:manage')) {
    res.status(403).json({
      error: 'Permissão insuficiente para alterar a retenção de logs (requer service:control ou rbac:manage).',
    });
    return;
  }

  const rawDays = Number(req.body?.retentionDays);
  if (
    !Number.isInteger(rawDays) ||
    rawDays < MIN_LOG_RETENTION_DAYS ||
    rawDays > MAX_LOG_RETENTION_DAYS
  ) {
    res.status(400).json({
      error: `A retenção de logs deve ser um número inteiro entre ${MIN_LOG_RETENTION_DAYS} e ${MAX_LOG_RETENTION_DAYS} dias.`,
    });
    return;
  }

  const rawMode = req.body?.defaultViewMode;
  const current = stateStore.get().systemSettings.logRetention ?? createDefaultLogRetentionConfig();
  const defaultViewMode: LogViewMode =
    rawMode === 'simple' || rawMode === 'detailed' ? rawMode : current.defaultViewMode;

  const now = new Date().toISOString();
  const nextSettings = {
    retentionDays: rawDays,
    defaultViewMode,
    updatedAt: now,
  };

  stateStore.update((draft) => {
    draft.systemSettings.logRetention = nextSettings;
    draft.systemSettings.updatedAt = now;
  });

  const { prunedFiles } = logEngine.configureRetention(rawDays);

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: req.user?.username,
    clientIp: req.ip,
    action: 'logs.retention_updated',
    message: `Retenção de logs configurada para ${rawDays} ${rawDays === 1 ? 'dia' : 'dias'} (modelo padrão: ${defaultViewMode === 'detailed' ? 'Detalhado' : 'Simplificado'}${prunedFiles > 0 ? `, ${prunedFiles} arquivo(s) antigo(s) removido(s)` : ''}).`,
  });

  res.json({
    settings: nextSettings,
    stats: logEngine.getStorageStats(),
    prunedFiles,
    canConfigure: true,
  });
});

logsAndSystemRouter.get('/logs/export', requirePermission('logs:read'), (req, res) => {
  const mode: LogViewMode = req.query.mode === 'simple' ? 'simple' : 'detailed';
  const format = req.query.format === 'json' ? 'json' : 'log';
  const source = typeof req.query.source === 'string' ? req.query.source : 'all';
  const level = typeof req.query.level === 'string' ? req.query.level : 'all';
  const search = typeof req.query.search === 'string' ? req.query.search : '';
  const rawDays = typeof req.query.days === 'string' ? req.query.days.trim().toLowerCase() : 'all';
  const daysParam: number | 'all' =
    rawDays === 'all' || !rawDays
      ? 'all'
      : Math.max(1, Number.parseInt(rawDays, 10) || logEngine.getRetentionDays());

  const entries = logEngine.queryLogs({
    days: daysParam,
    limit: 20_000,
    source,
    level,
    search,
  });

  const periodTag = daysParam === 'all' ? `${logEngine.getRetentionDays()}d` : `${daysParam}d`;

  if (format === 'json') {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="sambaguard-logs-detalhado-${periodTag}.json"`
    );
    res.send(
      JSON.stringify(
        {
          exportedAt: new Date().toISOString(),
          retentionDays: logEngine.getRetentionDays(),
          mode: 'detailed',
          count: entries.length,
          entries,
        },
        null,
        2
      )
    );
    return;
  }

  const lines = entries.map((e) =>
    mode === 'simple' ? formatSimpleLogExportLine(e) : formatDetailedLogExportLine(e)
  );
  const modeSlug = mode === 'simple' ? 'simplificado' : 'detalhado';
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader(
    'Content-Disposition',
    `attachment; filename="sambaguard-logs-${modeSlug}-${periodTag}.log"`
  );
  res.send(lines.join('\n'));
});

logsAndSystemRouter.get('/config/smb-conf/download', requirePermission('config:export'), (_req, res) => {
  const content = getCurrentSmbConfPreview();
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="smb.conf"');
  res.send(content);
});
