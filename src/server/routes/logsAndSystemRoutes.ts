import { Router } from 'express';
import { type AuthedRequest, requireAuth, requirePermission } from '../auth/session.ts';
import { logEngine } from '../samba/logWatcher.ts';
import {
  controlSambaService,
  getCurrentSmbConfPreview,
  getSystemOverview,
} from '../samba/systemAdapter.ts';

export const logsAndSystemRouter = Router();

logsAndSystemRouter.use(requireAuth);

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
