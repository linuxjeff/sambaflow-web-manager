import fs from 'node:fs';
import { Router } from 'express';
import { type AuthedRequest, requireAuth, requirePermission } from '../auth/session.ts';
import { serverConfig } from '../config.ts';
import { stateStore } from '../db/store.ts';
import {
  createSubdirectory,
  listDirectory,
  updateDirectoryPermissions,
} from '../samba/directoryManager.ts';
import { logEngine } from '../samba/logWatcher.ts';

export const directoriesRouter = Router();

directoriesRouter.use(requireAuth);

function collectSystemPasswdNames(filePath: string, minId: number): string[] {
  if (serverConfig.mode !== 'system' || !fs.existsSync(filePath)) return [];
  try {
    const lines = fs.readFileSync(filePath, 'utf-8').split('\n');
    const names: string[] = [];
    for (const line of lines) {
      const parts = line.split(':');
      if (parts.length < 3) continue;
      const name = parts[0];
      const id = Number(parts[2]);
      if (name && Number.isFinite(id) && id >= minId && id < 65000) {
        names.push(name);
      }
    }
    return names;
  } catch {
    return [];
  }
}

directoriesRouter.get('/options', requirePermission('directories:browse'), (_req, res) => {
  const state = stateStore.get();
  const owners = Array.from(
    new Set<string>([
      'root',
      'sambaguard',
      ...state.sambaUsers.map((u) => u.username),
      ...collectSystemPasswdNames('/etc/passwd', 1000),
      'nobody',
    ])
  );

  const groups = Array.from(
    new Set<string>([
      'sambashare',
      ...state.sambaGroups.map((g) => g.name),
      ...collectSystemPasswdNames('/etc/group', 1000),
      'root',
      'adm',
      'users',
      'nogroup',
    ])
  );

  res.json({ owners, groups });
});

directoriesRouter.get('/', requirePermission('directories:browse'), (req, res) => {
  try {
    const requestedPath = typeof req.query.path === 'string' ? req.query.path : undefined;
    const listing = listDirectory(requestedPath);
    res.json(listing);
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Não foi possível listar o diretório.',
    });
  }
});

directoriesRouter.post('/mkdir', requirePermission('directories:write'), (req: AuthedRequest, res) => {
  try {
    const parentPath = typeof req.body?.parentPath === 'string' ? req.body.parentPath : undefined;
    const name = String(req.body?.name || '');
    const modeOctal = String(req.body?.modeOctal || '0770');
    const owner = String(req.body?.owner || 'root');
    const group = String(req.body?.group || 'sambashare');

    const entry = createSubdirectory(parentPath, name, modeOctal, owner, group);

    logEngine.record({
      source: 'audit',
      level: 'audit',
      username: req.user?.username,
      action: 'directory.created',
      message: `Diretório "${entry.path}" criado (modo ${entry.modeOctal}, ${entry.owner}:${entry.group}).`,
    });

    res.status(201).json({ entry });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Erro ao criar diretório.',
    });
  }
});

directoriesRouter.put(
  '/permissions',
  requirePermission('directories:write'),
  async (req: AuthedRequest, res) => {
    try {
      const targetPath = String(req.body?.path || '');
      const modeOctal = String(req.body?.modeOctal || '0770');
      const owner = String(req.body?.owner || 'root');
      const group = String(req.body?.group || 'sambashare');

      const result = await updateDirectoryPermissions(
        targetPath,
        {
          modeOctal,
          owner,
          group,
        },
        req.user?.username
      );

      logEngine.record({
        source: 'audit',
        level: 'audit',
        username: req.user?.username,
        action: 'directory.chmod',
        message: `Permissões POSIX de "${result.path}" alteradas para ${result.modeOctal} (${result.owner}:${result.group}).`,
      });

      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Erro ao aplicar permissões POSIX.',
      });
    }
  }
);
