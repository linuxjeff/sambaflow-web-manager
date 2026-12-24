import crypto from 'node:crypto';
import fs from 'node:fs';
import { Router } from 'express';
import type { SambaShare } from '../../shared/types.ts';
import { type AuthedRequest, requireAuth, requirePermission } from '../auth/session.ts';
import { stateStore } from '../db/store.ts';
import {
  cleanupDelegatedFileStaging,
  sweepExpiredSharesAndDelegations,
  syncEffectiveSmbConfigAndAcls,
} from '../samba/delegationManager.ts';
import { resolveConfinedPath } from '../samba/directoryManager.ts';
import { logEngine } from '../samba/logWatcher.ts';
import {
  sanitizePrincipalList,
  validateOctalMask,
  validateShareName,
} from '../samba/smbConfParser.ts';
import { getCurrentSmbConfPreview, validateAndSyncSmbConf } from '../samba/systemAdapter.ts';

export const sharesRouter = Router();

sharesRouter.use(requireAuth);

const ALLOWED_VFS = new Set(['full_audit', 'acl_xattr', 'recycle', 'shadow_copy2']);
const POSIX_GROUP_RE = /^[a-z_][a-z0-9._-]{1,31}$/;

function sanitizeForceGroup(raw: unknown): string {
  const cleaned = String(raw || '').trim().toLowerCase();
  if (!cleaned) return '';
  if (!POSIX_GROUP_RE.test(cleaned)) {
    throw new Error(
      'Grupo forçado inválido. Utilize apenas um nome de grupo POSIX válido (2–32 caracteres, letras minúsculas, números, ".", "_" ou "-").'
    );
  }
  return cleaned;
}

function sanitizeVfs(input: unknown): string[] {
  if (!Array.isArray(input)) return ['full_audit'];
  return Array.from(
    new Set(input.filter((v): v is string => typeof v === 'string' && ALLOWED_VFS.has(v)))
  );
}

function parseShareExpiresAt(raw: unknown): string | null {
  if (raw === undefined || raw === null || raw === '') return null;
  if (typeof raw !== 'string') {
    throw new Error('Data de expiração inválida.');
  }
  const ts = Date.parse(raw.trim());
  if (!Number.isFinite(ts)) {
    throw new Error('Data de expiração inválida.');
  }
  if (ts <= Date.now() + 30_000) {
    throw new Error('A data/hora de expiração do compartilhamento deve estar no futuro.');
  }
  return new Date(ts).toISOString();
}

sharesRouter.get('/', requirePermission('shares:read'), async (_req, res) => {
  await sweepExpiredSharesAndDelegations().catch(() => {});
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
        .filter((d) => d.isDirectory() && d.name !== '.delegated')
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
  const syncRes = await syncEffectiveSmbConfigAndAcls(req.user?.username || 'admin');

  logEngine.record({
    source: 'audit',
    level: 'audit',
    username: req.user?.username,
    action: 'smbconf.global_updated',
    message: `Seção [global] atualizada (WORKGROUP=${next.globalConfig.workgroup}, minProtocol=${minProtocol}).`,
  });

  res.json({ globalConfig: next.globalConfig, warning: syncRes.warning });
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
    const forceGroup = sanitizeForceGroup(body.forceGroup);

    const expiresAt = parseShareExpiresAt(body.expiresAt);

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
      expiresAt,
      updatedAt: new Date().toISOString(),
    };

    stateStore.update((draft) => {
      draft.shares.push(share);
    });

    const syncRes = await syncEffectiveSmbConfigAndAcls(req.user?.username || 'admin', {
      affectedShareIds: [share.id],
    });

    logEngine.record({
      source: 'smbd',
      level: 'audit',
      username: req.user?.username,
      share: share.name,
      action: 'share.created',
      message: `Compartilhamento [${share.name}] criado apontando para ${share.path}${expiresAt ? ` (expira em ${expiresAt})` : ''}.`,
    });

    res.status(201).json({ share, warning: syncRes.warning });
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

    const nextExpiresAt =
      body.expiresAt !== undefined
        ? body.expiresAt === existing.expiresAt
          ? existing.expiresAt
          : parseShareExpiresAt(body.expiresAt)
        : existing.expiresAt ?? null;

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
        body.forceGroup !== undefined ? sanitizeForceGroup(body.forceGroup) : existing.forceGroup,
      inheritAcls:
        typeof body.inheritAcls === 'boolean' ? body.inheritAcls : existing.inheritAcls,
      vfsObjects:
        body.vfsObjects !== undefined ? sanitizeVfs(body.vfsObjects) : existing.vfsObjects,
      enabled: typeof body.enabled === 'boolean' ? body.enabled : existing.enabled,
      expiresAt: nextExpiresAt,
      updatedAt: new Date().toISOString(),
    };

    const renamed = existing.name !== updatedShare.name;
    const closeShareNames = new Set<string>();
    if (renamed) {
      closeShareNames.add(existing.name);
    }
    if (!updatedShare.enabled) {
      closeShareNames.add(updatedShare.name);
    }

    stateStore.update((draft) => {
      const idx = draft.shares.findIndex((s) => s.id === id);
      if (idx >= 0) draft.shares[idx] = updatedShare;
      for (const grant of draft.delegatedShares ?? []) {
        if (grant.baseShareId !== id) continue;
        if (renamed) {
          grant.baseShareName = updatedShare.name;
          if (grant.itemType === 'share' && !grant.subPath) {
            grant.sambaShareName = updatedShare.name;
            grant.itemName = updatedShare.name;
          }
        }
        if (!updatedShare.enabled && grant.active) {
          closeShareNames.add(grant.sambaShareName);
        }
      }
    });

    const syncRes = await syncEffectiveSmbConfigAndAcls(req.user?.username || 'admin', {
      affectedShareIds: [updatedShare.id],
      closeShareNames: closeShareNames.size > 0 ? Array.from(closeShareNames) : undefined,
    });

    logEngine.record({
      source: 'smbd',
      level: 'audit',
      username: req.user?.username,
      share: updatedShare.name,
      action: 'share.updated',
      message: `Compartilhamento [${updatedShare.name}] atualizado e gravado em smb.conf.`,
    });

    res.json({ share: updatedShare, warning: syncRes.warning });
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

  const relatedGrants = (state.delegatedShares ?? []).filter((g) => g.baseShareId === id);
  for (const grant of relatedGrants) {
    if (grant.itemType === 'file') {
      cleanupDelegatedFileStaging(grant.id);
    }
  }

  stateStore.update((draft) => {
    draft.shares = draft.shares.filter((s) => s.id !== id);
    draft.delegatedShares = draft.delegatedShares.filter((g) => g.baseShareId !== id);
  });

  const syncRes = await syncEffectiveSmbConfigAndAcls(req.user?.username || 'admin', {
    closeShareNames: [existing.name, ...relatedGrants.map((g) => g.sambaShareName)],
  });

  logEngine.record({
    source: 'smbd',
    level: 'warn',
    username: req.user?.username,
    share: existing.name,
    action: 'share.deleted',
    message: `Compartilhamento [${existing.name}] removido de smb.conf (diretório físico preservado).`,
  });

  res.json({ ok: true, warning: syncRes.warning });
});
