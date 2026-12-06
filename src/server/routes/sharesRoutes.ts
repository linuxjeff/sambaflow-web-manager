import crypto from 'node:crypto';
import fs from 'node:fs';
import { Router } from 'express';
import type { SambaShare } from '../../shared/types.ts';
import { type AuthedRequest, requireAuth, requirePermission } from '../auth/session.ts';
import { stateStore } from '../db/store.ts';
import { resolveConfinedPath } from '../samba/directoryManager.ts';
import { logEngine } from '../samba/logWatcher.ts';
import { reloadSmbdService, syncOsShareDirectory } from '../samba/osProvisioner.ts';
import {
  sanitizePrincipalList,
  validateOctalMask,
  validateShareName,
  writeSmbConf,
} from '../samba/smbConfParser.ts';
import { getCurrentSmbConfPreview, validateAndSyncSmbConf } from '../samba/systemAdapter.ts';

export const sharesRouter = Router();

sharesRouter.use(requireAuth);

const ALLOWED_VFS = new Set(['full_audit', 'acl_xattr', 'recycle', 'shadow_copy2']);

function sanitizeVfs(input: unknown): string[] {
  if (!Array.isArray(input)) return ['full_audit'];
  return Array.from(
    new Set(input.filter((v): v is string => typeof v === 'string' && ALLOWED_VFS.has(v)))
  );
}

sharesRouter.get('/', requirePermission('shares:read'), (_req, res) => {
  const state = stateStore.get();
  res.json({
    globalConfig: state.globalConfig,
    shares: state.shares,
  });
});

sharesRouter.get('/options', requirePermission('shares:read'), (_req, res) => {
  const state = stateStore.get();
  const rootPath = resolveConfinedPath();
  let folders: string[] = [];
  try {
    if (fs.existsSync(rootPath)) {
      folders = fs
        .readdirSync(rootPath, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .map((d) => d.name)
        .sort((a, b) => a.localeCompare(b, 'pt-BR'));
    }
  } catch {
    folders = [];
  }

  res.json({
    shareRootPath: rootPath,
    folders,
    users: state.sambaUsers.map((u) => ({
      username: u.username,
      fullName: u.fullName,
      enabled: u.enabled,
    })),
    groups: state.sambaGroups.map((g) => ({
      name: g.name,
      description: g.description,
    })),
  });
});

sharesRouter.get('/smb-conf', requirePermission('shares:read'), (_req, res) => {
  res.json({ content: getCurrentSmbConfPreview() });
});

sharesRouter.post('/validate', requirePermission('service:control'), async (req: AuthedRequest, res) => {
  try {
    const result = await validateAndSyncSmbConf(req.user!.username);
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Erro ao validar smb.conf.' });
  }
});

sharesRouter.put('/global', requirePermission('shares:write'), async (req: AuthedRequest, res) => {
  const body = req.body ?? {};
  const workgroup = String(body.workgroup || 'WORKGROUP')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_-]/g, '')
    .slice(0, 15);
  const serverString = String(body.serverString || 'SambaGuard File Server (%h)')
    .replace(/[\r\n]/g, '')
    .slice(0, 80);
  const minProtocol = ['SMB2_10', 'SMB3', 'SMB3_02', 'SMB3_11'].includes(body.minProtocol)
    ? body.minProtocol
    : 'SMB2_10';
  const maxProtocol = ['SMB3', 'SMB3_02', 'SMB3_11'].includes(body.maxProtocol)
    ? body.maxProtocol
    : 'SMB3_11';
  const logLevel = Math.min(Math.max(Number(body.logLevel) || 2, 0), 5);
  const maxLogSize = Math.min(Math.max(Number(body.maxLogSize) || 5000, 100), 100000);

  stateStore.update((draft) => {
    draft.globalConfig = {
      ...draft.globalConfig,
      workgroup: workgroup || 'WORKGROUP',
      serverString,
      minProtocol,
      maxProtocol,
      logLevel,
      maxLogSize,
      usershareAllowGuests: Boolean(body.usershareAllowGuests),
    };
  });

  const next = stateStore.get();
  writeSmbConf(next.globalConfig, next.shares);
  const reloadRes = await reloadSmbdService(req.user?.username);

  logEngine.record({
    source: 'audit',
    level: 'audit',
    username: req.user?.username,
    action: 'smbconf.global_updated',
    message: `Seção [global] atualizada (WORKGROUP=${next.globalConfig.workgroup}, minProtocol=${minProtocol}).`,
  });

  res.json({ globalConfig: next.globalConfig, warning: reloadRes.warning });
});

sharesRouter.post('/', requirePermission('shares:write'), async (req: AuthedRequest, res) => {
  try {
    const body = req.body ?? {};
    const name = String(body.name || '').trim();
    const nameErr = validateShareName(name);
    if (nameErr) {
      res.status(400).json({ error: nameErr });
      return;
    }

    const state = stateStore.get();
    if (state.shares.some((s) => s.name.toLowerCase() === name.toLowerCase())) {
      res.status(409).json({ error: `O compartilhamento "[${name}]" já existe.` });
      return;
    }

    const resolvedPath = resolveConfinedPath(String(body.path || name));
    if (body.createDirectoryIfMissing !== false && !fs.existsSync(resolvedPath)) {
      fs.mkdirSync(resolvedPath, { recursive: true, mode: 0o775 });
    }

    const createMask = validateOctalMask(String(body.createMask || '0660'))
      ? String(body.createMask)
      : '0660';
    const directoryMask = validateOctalMask(String(body.directoryMask || '0770'))
      ? String(body.directoryMask)
      : '0770';
    const forceGroup = String(body.forceGroup || '').trim().replace(/[^a-zA-Z0-9._-]/g, '');

    const share: SambaShare = {
      id: `share-${crypto.randomUUID().slice(0, 8)}`,
      name,
      path: resolvedPath,
      comment: String(body.comment || '').replace(/[\r\n]/g, ' ').slice(0, 140),
      browseable: body.browseable !== false,
      readOnly: Boolean(body.readOnly),
      guestOk: Boolean(body.guestOk),
      validUsers: sanitizePrincipalList(body.validUsers),
      writeList: sanitizePrincipalList(body.writeList),
      readList: sanitizePrincipalList(body.readList),
      adminUsers: sanitizePrincipalList(body.adminUsers),
      createMask,
      directoryMask,
      forceGroup,
      inheritAcls: body.inheritAcls !== false,
      vfsObjects: sanitizeVfs(body.vfsObjects),
      enabled: body.enabled !== false,
      updatedAt: new Date().toISOString(),
    };

    stateStore.update((draft) => {
      draft.shares.push(share);
    });

    const next = stateStore.get();
    writeSmbConf(next.globalConfig, next.shares);
    const aclRes = await syncOsShareDirectory(share, req.user?.username);
    const reloadRes = await reloadSmbdService(req.user?.username);
    const warning = [aclRes.warning, reloadRes.warning].filter(Boolean).join(' ') || undefined;

    logEngine.record({
      source: 'smbd',
      level: 'audit',
      username: req.user?.username,
      share: share.name,
      action: 'share.created',
      message: `Compartilhamento [${share.name}] criado apontando para ${share.path}.`,
    });

    res.status(201).json({ share, warning });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Dados inválidos.' });
  }
});

sharesRouter.put('/:id', requirePermission('shares:write'), async (req: AuthedRequest, res) => {
  try {
    const { id } = req.params;
    const state = stateStore.get();
    const existing = state.shares.find((s) => s.id === id);
    if (!existing) {
      res.status(404).json({ error: 'Compartilhamento não encontrado.' });
      return;
    }

    const body = req.body ?? {};
    const name = body.name ? String(body.name).trim() : existing.name;
    const nameErr = validateShareName(name);
    if (nameErr) {
      res.status(400).json({ error: nameErr });
      return;
    }
    if (
      state.shares.some(
        (s) => s.id !== id && s.name.toLowerCase() === name.toLowerCase()
      )
    ) {
      res.status(409).json({ error: `Já existe outro compartilhamento chamado "[${name}]".` });
      return;
    }

    const resolvedPath = body.path ? resolveConfinedPath(String(body.path)) : existing.path;
    const createMask =
      body.createMask && validateOctalMask(String(body.createMask))
        ? String(body.createMask)
        : existing.createMask;
    const directoryMask =
      body.directoryMask && validateOctalMask(String(body.directoryMask))
        ? String(body.directoryMask)
        : existing.directoryMask;

    const updatedShare: SambaShare = {
      ...existing,
      name,
      path: resolvedPath,
      comment:
        body.comment !== undefined
          ? String(body.comment).replace(/[\r\n]/g, ' ').slice(0, 140)
          : existing.comment,
      browseable: typeof body.browseable === 'boolean' ? body.browseable : existing.browseable,
      readOnly: typeof body.readOnly === 'boolean' ? body.readOnly : existing.readOnly,
      guestOk: typeof body.guestOk === 'boolean' ? body.guestOk : existing.guestOk,
      validUsers:
        body.validUsers !== undefined
          ? sanitizePrincipalList(body.validUsers)
          : existing.validUsers,
      writeList:
        body.writeList !== undefined ? sanitizePrincipalList(body.writeList) : existing.writeList,
      readList:
        body.readList !== undefined ? sanitizePrincipalList(body.readList) : existing.readList,
      adminUsers:
        body.adminUsers !== undefined
          ? sanitizePrincipalList(body.adminUsers)
          : existing.adminUsers,
      createMask,
      directoryMask,
      forceGroup:
        body.forceGroup !== undefined
          ? String(body.forceGroup).trim().replace(/[^a-zA-Z0-9._-]/g, '')
          : existing.forceGroup,
      inheritAcls:
        typeof body.inheritAcls === 'boolean' ? body.inheritAcls : existing.inheritAcls,
      vfsObjects:
        body.vfsObjects !== undefined ? sanitizeVfs(body.vfsObjects) : existing.vfsObjects,
      enabled: typeof body.enabled === 'boolean' ? body.enabled : existing.enabled,
      updatedAt: new Date().toISOString(),
    };

    stateStore.update((draft) => {
      const idx = draft.shares.findIndex((s) => s.id === id);
      if (idx >= 0) draft.shares[idx] = updatedShare;
    });

    const next = stateStore.get();
    writeSmbConf(next.globalConfig, next.shares);
    const aclRes = await syncOsShareDirectory(updatedShare, req.user?.username);
    const reloadRes = await reloadSmbdService(req.user?.username);
    const warning = [aclRes.warning, reloadRes.warning].filter(Boolean).join(' ') || undefined;

    logEngine.record({
      source: 'smbd',
      level: 'audit',
      username: req.user?.username,
      share: updatedShare.name,
      action: 'share.updated',
      message: `Compartilhamento [${updatedShare.name}] atualizado e gravado em smb.conf.`,
    });

    res.json({ share: updatedShare, warning });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Erro ao atualizar compartilhamento.' });
  }
});

sharesRouter.delete('/:id', requirePermission('shares:delete'), async (req: AuthedRequest, res) => {
  const { id } = req.params;
  const state = stateStore.get();
  const existing = state.shares.find((s) => s.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Compartilhamento não encontrado.' });
    return;
  }

  stateStore.update((draft) => {
    draft.shares = draft.shares.filter((s) => s.id !== id);
  });

  const next = stateStore.get();
  writeSmbConf(next.globalConfig, next.shares);
  const reloadRes = await reloadSmbdService(req.user?.username);

  logEngine.record({
    source: 'smbd',
    level: 'warn',
    username: req.user?.username,
    share: existing.name,
    action: 'share.deleted',
    message: `Compartilhamento [${existing.name}] removido de smb.conf (diretório físico preservado).`,
  });

  res.json({ ok: true, warning: reloadRes.warning });
});
