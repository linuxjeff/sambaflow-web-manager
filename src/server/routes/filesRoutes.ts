import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Router } from 'express';
import type {
  AuthenticatedUser,
  CollaboratorOption,
  DelegatedItemType,
  DelegatedShareGrant,
  PreviewKind,
  SambaGroup,
  SambaShare,
  SambaUserAccount,
  WebFileEntry,
  WebShareAccessLevel,
  WebShareSummary,
} from '../../shared/types.ts';
import { type AuthedRequest, requireAuth, requirePermission } from '../auth/session.ts';
import { stateStore } from '../db/store.ts';
import {
  buildDelegatedSambaShareName,
  cleanupDelegatedFileStaging,
  isGrantCurrentlyActive,
  isShareCurrentlyActive,
  materializeDelegatedFileStaging,
  sweepExpiredSharesAndDelegations,
  syncEffectiveSmbConfigAndAcls,
} from '../samba/delegationManager.ts';
import { resolveConfinedPath } from '../samba/directoryManager.ts';
import { logEngine } from '../samba/logWatcher.ts';

export const filesRouter = Router();

filesRouter.use(requireAuth);
filesRouter.use(requirePermission('files:access'));

const MAX_UPLOAD_BYTES = 100 * 1024 * 1024; // 100 MB per file
const MAX_PREVIEW_BYTES = 50 * 1024 * 1024; // 50 MB for inline PDF/image preview
const MAX_EXPIRATION_DAYS = 365;

// Strict inline preview allowlist — intentionally excludes SVG/HTML/XML to prevent script execution
const PREVIEW_MEDIA_BY_EXT: Record<string, { mime: string; kind: Exclude<PreviewKind, null> }> = {
  '.pdf': { mime: 'application/pdf', kind: 'pdf' },
  '.png': { mime: 'image/png', kind: 'image' },
  '.jpg': { mime: 'image/jpeg', kind: 'image' },
  '.jpeg': { mime: 'image/jpeg', kind: 'image' },
  '.gif': { mime: 'image/gif', kind: 'image' },
  '.webp': { mime: 'image/webp', kind: 'image' },
  '.bmp': { mime: 'image/bmp', kind: 'image' },
  '.avif': { mime: 'image/avif', kind: 'image' },
};

export function detectPreviewKind(filename: string): PreviewKind {
  const ext = path.extname(filename).toLowerCase();
  return PREVIEW_MEDIA_BY_EXT[ext]?.kind ?? null;
}

function getPreviewMime(filename: string): { mime: string; kind: Exclude<PreviewKind, null> } | null {
  const ext = path.extname(filename).toLowerCase();
  return PREVIEW_MEDIA_BY_EXT[ext] ?? null;
}

/**
 * Resolves the direct (non-delegated) web file access level ('none' | 'read' | 'write')
 * for an authenticated user on a given Samba share.
 */
export function resolveUserShareAccess(
  user: AuthenticatedUser,
  share: SambaShare,
  sambaUsers: SambaUserAccount[],
  sambaGroups: SambaGroup[]
): WebShareAccessLevel {
  if (!isShareCurrentlyActive(share)) return 'none';

  // Administrators and Samba operators with share write rights have full file access
  if (
    user.effectivePermissions.includes('rbac:manage') ||
    user.effectivePermissions.includes('shares:write')
  ) {
    return 'write';
  }

  const principals = new Set<string>([user.username]);
  const sambaAccount = sambaUsers.find(
    (u) => u.username === user.username && u.enabled
  );
  if (sambaAccount) {
    for (const grp of sambaAccount.groups) {
      principals.add(`@${grp}`);
    }
  }
  for (const grp of sambaGroups) {
    if (grp.members.includes(user.username)) {
      principals.add(`@${grp.name}`);
    }
  }

  if (share.adminUsers.some((p) => principals.has(p))) return 'write';
  if (share.writeList.some((p) => principals.has(p))) return 'write';
  if (share.readList.some((p) => principals.has(p))) return 'read';

  if (share.validUsers.length > 0) {
    if (share.validUsers.some((p) => principals.has(p))) {
      return share.readOnly ? 'read' : 'write';
    }
    return 'none';
  }

  // Open share (no validUsers restriction)
  return share.readOnly ? 'read' : 'write';
}

interface ResolvedAccessTarget {
  shareSummary: WebShareSummary;
  auditShareName: string;
  access: 'read' | 'write';
  shareRoot: string;
  singleFile?: {
    fullPath: string;
    name: string;
  };
}

/**
 * Resolves a relative path strictly inside a share's root directory.
 * Blocks "..", absolute escapes, null bytes, and symlinks pointing outside shareRoot.
 */
function resolvePathInShare(shareRoot: string, relativeInput?: string): string {
  const realRoot = fs.realpathSync(shareRoot);
  if (!relativeInput || relativeInput === '/' || relativeInput === '.') {
    return realRoot;
  }
  if (relativeInput.includes('\0') || relativeInput.includes('\\')) {
    throw new Error('Caminho inválido.');
  }

  const trimmed = relativeInput.replace(/^\/+/, '');
  const candidate = path.resolve(realRoot, trimmed);
  if (candidate !== realRoot && !candidate.startsWith(realRoot + path.sep)) {
    throw new Error('Acesso negado: caminho fora do compartilhamento.');
  }

  if (fs.existsSync(candidate)) {
    const realTarget = fs.realpathSync(candidate);
    if (realTarget !== realRoot && !realTarget.startsWith(realRoot + path.sep)) {
      throw new Error('Link simbólico fora do compartilhamento bloqueado.');
    }
    return realTarget;
  }

  // For paths not yet created, verify the parent directory stays inside shareRoot
  const parent = path.dirname(candidate);
  if (fs.existsSync(parent)) {
    const realParent = fs.realpathSync(parent);
    if (realParent !== realRoot && !realParent.startsWith(realRoot + path.sep)) {
      throw new Error('Acesso negado: diretório pai fora do compartilhamento.');
    }
  }

  return candidate;
}

function getShareAndAccess(
  user: AuthenticatedUser,
  shareId: string
): ResolvedAccessTarget | null {
  const state = stateStore.get();
  const nowMs = Date.now();

  // Case 1: Dedicated subfolder or single-file delegation ("delegation:<grantId>")
  if (shareId.startsWith('delegation:')) {
    const grantId = shareId.slice('delegation:'.length);
    const grant = (state.delegatedShares ?? []).find((g) => g.id === grantId);
    if (!grant) return null;

    const baseShare = state.shares.find((s) => s.id === grant.baseShareId);
    if (!isGrantCurrentlyActive(grant, baseShare, nowMs) || !baseShare) return null;

    const isAdmin =
      user.effectivePermissions.includes('rbac:manage') ||
      user.effectivePermissions.includes('shares:write');
    if (grant.targetUsername !== user.username && grant.ownerUsername !== user.username && !isAdmin) {
      return null;
    }

    const baseRoot = resolveConfinedPath(baseShare.path);
    if (!fs.existsSync(baseRoot)) return null;

    const targetPath = resolvePathInShare(baseRoot, grant.subPath);
    if (!fs.existsSync(targetPath)) return null;

    const stat = fs.lstatSync(targetPath);
    if (stat.isSymbolicLink()) return null;

    if (grant.itemType === 'file') {
      if (!stat.isFile()) return null;
      return {
        shareSummary: {
          id: `delegation:${grant.id}`,
          name: grant.sambaShareName,
          comment: `Arquivo "${grant.itemName}" compartilhado por ${grant.ownerUsername}`,
          readOnly: true,
          access: 'read',
          canDelegate: false,
          isDelegated: true,
          delegationId: grant.id,
          delegatedItemType: 'file',
          delegatedBy: grant.ownerUsername,
          expiresAt: grant.expiresAt,
        },
        auditShareName: grant.sambaShareName,
        access: 'read',
        shareRoot: path.dirname(targetPath),
        singleFile: {
          fullPath: targetPath,
          name: path.basename(targetPath),
        },
      };
    }

    if (!stat.isDirectory()) return null;
    return {
      shareSummary: {
        id: `delegation:${grant.id}`,
        name: grant.sambaShareName,
        comment: `Pasta "${grant.itemName}" compartilhada por ${grant.ownerUsername}`,
        readOnly: grant.access !== 'write',
        access: grant.access,
        canDelegate: false,
        isDelegated: true,
        delegationId: grant.id,
        delegatedItemType: 'folder',
        delegatedBy: grant.ownerUsername,
        expiresAt: grant.expiresAt,
      },
      auditShareName: grant.sambaShareName,
      access: grant.access,
      shareRoot: targetPath,
    };
  }

  // Case 2: Base Samba share (with optional full-share delegation merge)
  const share = state.shares.find((s) => s.id === shareId);
  if (!share || !isShareCurrentlyActive(share, nowMs)) return null;

  const baseAccess = resolveUserShareAccess(user, share, state.sambaUsers, state.sambaGroups);

  // Check active non-expired full-share delegations targeting this user
  const fullShareGrants = (state.delegatedShares ?? []).filter(
    (g) =>
      g.baseShareId === share.id &&
      g.itemType === 'share' &&
      !g.subPath &&
      g.targetUsername === user.username &&
      isGrantCurrentlyActive(g, share, nowMs)
  );

  let effectiveAccess: WebShareAccessLevel = baseAccess;
  let activeGrant: DelegatedShareGrant | undefined;

  for (const grant of fullShareGrants) {
    if (effectiveAccess === 'none') {
      effectiveAccess = grant.access;
      activeGrant = grant;
    } else if (effectiveAccess === 'read' && grant.access === 'write') {
      effectiveAccess = 'write';
      activeGrant = grant;
    }
  }

  if (effectiveAccess === 'none') return null;

  const shareRoot = resolveConfinedPath(share.path);
  if (!fs.existsSync(shareRoot)) {
    fs.mkdirSync(shareRoot, { recursive: true, mode: 0o770 });
  }

  const isDelegatedOnly = baseAccess === 'none' && Boolean(activeGrant);

  return {
    shareSummary: {
      id: share.id,
      name: share.name,
      comment: isDelegatedOnly && activeGrant
        ? `Compartilhado por ${activeGrant.ownerUsername}${share.comment ? ` — ${share.comment}` : ''}`
        : share.comment,
      readOnly: effectiveAccess === 'read',
      access: effectiveAccess,
      canDelegate: baseAccess === 'write',
      isDelegated: isDelegatedOnly,
      delegationId: isDelegatedOnly ? activeGrant?.id : undefined,
      delegatedItemType: isDelegatedOnly ? 'share' : undefined,
      delegatedBy: isDelegatedOnly ? activeGrant?.ownerUsername : undefined,
      expiresAt: isDelegatedOnly ? activeGrant?.expiresAt : share.expiresAt ?? null,
    },
    auditShareName: share.name,
    access: effectiveAccess,
    shareRoot,
  };
}

function sanitizeFileName(raw: string): string {
  const name = raw.trim();
  if (!name || name === '.' || name === '..') {
    throw new Error('Nome de arquivo inválido.');
  }
  if (name.length > 180) {
    throw new Error('Nome de arquivo muito longo (máximo 180 caracteres).');
  }
  if (/[/\\\0\x00-\x1f\x7f]/.test(name)) {
    throw new Error('O nome do arquivo contém caracteres não permitidos.');
  }
  if (name.startsWith('.sambaguard-upload-')) {
    throw new Error('Nome de arquivo reservado.');
  }
  return name;
}

function buildContentDisposition(filename: string, mode: 'attachment' | 'inline'): string {
  const asciiFallback = filename.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
  const encodedUtf8 = encodeURIComponent(filename);
  return `${mode}; filename="${asciiFallback}"; filename*=UTF-8''${encodedUtf8}`;
}

function parseExpirationInput(body: {
  durationMinutes?: unknown;
  expiresAt?: unknown;
}): string | null {
  if (body.durationMinutes !== undefined && body.durationMinutes !== null && body.durationMinutes !== '') {
    const mins = Number(body.durationMinutes);
    if (!Number.isFinite(mins) || mins < 1 || mins > MAX_EXPIRATION_DAYS * 24 * 60) {
      throw new Error(`Duração inválida. Escolha entre 1 minuto e ${MAX_EXPIRATION_DAYS} dias.`);
    }
    return new Date(Date.now() + Math.round(mins * 60_000)).toISOString();
  }

  if (typeof body.expiresAt === 'string' && body.expiresAt.trim()) {
    const ts = Date.parse(body.expiresAt.trim());
    if (!Number.isFinite(ts)) {
      throw new Error('Data/hora de expiração inválida.');
    }
    const now = Date.now();
    if (ts <= now + 30_000) {
      throw new Error('A data/hora de expiração precisa estar no futuro.');
    }
    if (ts > now + MAX_EXPIRATION_DAYS * 24 * 60 * 60 * 1000) {
      throw new Error(`A validade máxima permitida é de ${MAX_EXPIRATION_DAYS} dias.`);
    }
    return new Date(ts).toISOString();
  }

  return null;
}

/**
 * Lists all shares (direct and delegated) accessible to the logged-in user via Web.
 */
filesRouter.get('/shares', async (req: AuthedRequest, res) => {
  await sweepExpiredSharesAndDelegations().catch(() => {});
  const state = stateStore.get();
  const user = req.user!;
  const nowMs = Date.now();
  const accessible: WebShareSummary[] = [];

  for (const share of state.shares) {
    const resolved = getShareAndAccess(user, share.id);
    if (resolved) {
      accessible.push(resolved.shareSummary);
    }
  }

  // Append active subfolder / single-file delegations shared with this user
  for (const grant of state.delegatedShares ?? []) {
    if (grant.targetUsername !== user.username) continue;
    if (grant.itemType === 'share' && !grant.subPath) continue;
    const baseShare = state.shares.find((s) => s.id === grant.baseShareId);
    if (!isGrantCurrentlyActive(grant, baseShare, nowMs)) continue;

    const resolved = getShareAndAccess(user, `delegation:${grant.id}`);
    if (resolved) {
      accessible.push(resolved.shareSummary);
    }
  }

  res.json({ shares: accessible });
});

/**
 * Lists files and folders inside an authorized share or delegated item.
 */
filesRouter.get('/list', async (req: AuthedRequest, res) => {
  try {
    await sweepExpiredSharesAndDelegations().catch(() => {});
    const shareId = String(req.query.shareId || '');
    const subPath = typeof req.query.subPath === 'string' ? req.query.subPath : '';
    const resolved = getShareAndAccess(req.user!, shareId);
    if (!resolved) {
      res.status(403).json({ error: 'Você não tem permissão para acessar este compartilhamento (ou ele expirou).' });
      return;
    }

    // Single-file delegation: expose ONLY that exact file
    if (resolved.singleFile) {
      const stat = fs.lstatSync(resolved.singleFile.fullPath);
      const entry: WebFileEntry = {
        name: resolved.singleFile.name,
        relativePath: resolved.singleFile.name,
        isDirectory: false,
        sizeBytes: stat.size,
        modifiedAt: stat.mtime.toISOString(),
        previewKind: detectPreviewKind(resolved.singleFile.name),
      };
      res.json({
        share: resolved.shareSummary,
        subPath: '',
        entries: [entry],
      });
      return;
    }

    const targetDir = resolvePathInShare(resolved.shareRoot, subPath);
    if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
      res.status(404).json({ error: 'Pasta não encontrada.' });
      return;
    }

    const realRoot = fs.realpathSync(resolved.shareRoot);
    const dirents = fs.readdirSync(targetDir, { withFileTypes: true });
    const entries: WebFileEntry[] = [];

    for (const dirent of dirents) {
      if (dirent.name.startsWith('.sambaguard-upload-') || dirent.name === '.delegated') continue;
      const fullPath = path.join(targetDir, dirent.name);
      let stat: fs.Stats;
      try {
        stat = fs.lstatSync(fullPath);
        if (stat.isSymbolicLink()) continue; // Skip symlinks for safe web browsing
      } catch {
        continue;
      }

      const rel = path.relative(realRoot, fullPath).split(path.sep).join('/');
      entries.push({
        name: dirent.name,
        relativePath: rel,
        isDirectory: stat.isDirectory(),
        sizeBytes: stat.size,
        modifiedAt: stat.mtime.toISOString(),
        previewKind: stat.isDirectory() ? null : detectPreviewKind(dirent.name),
      });
    }

    entries.sort((a, b) => {
      if (a.isDirectory !== b.isDirectory) return a.isDirectory ? -1 : 1;
      return a.name.localeCompare(b.name, 'pt-BR');
    });

    const currentSubPath = path.relative(realRoot, targetDir).split(path.sep).join('/');

    res.json({
      share: resolved.shareSummary,
      subPath: currentSubPath === '.' ? '' : currentSubPath,
      entries,
    });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Não foi possível listar os arquivos.',
    });
  }
});

/**
 * Serves an allowlisted image or PDF file inline for the Web Viewer.
 */
filesRouter.get('/preview', async (req: AuthedRequest, res) => {
  try {
    await sweepExpiredSharesAndDelegations().catch(() => {});
    const shareId = String(req.query.shareId || '');
    const filePath = String(req.query.filePath || '');
    if (!filePath) {
      res.status(400).json({ error: 'Informe o arquivo para visualização.' });
      return;
    }

    const resolved = getShareAndAccess(req.user!, shareId);
    if (!resolved) {
      res.status(403).json({ error: 'Sem permissão para visualizar arquivos deste compartilhamento.' });
      return;
    }

    let targetFile: string;
    if (resolved.singleFile) {
      if (path.basename(filePath) !== resolved.singleFile.name) {
        res.status(403).json({ error: 'Acesso restrito apenas ao arquivo compartilhado.' });
        return;
      }
      targetFile = resolved.singleFile.fullPath;
    } else {
      targetFile = resolvePathInShare(resolved.shareRoot, filePath);
    }

    if (!fs.existsSync(targetFile)) {
      res.status(404).json({ error: 'Arquivo não encontrado.' });
      return;
    }

    const stat = fs.lstatSync(targetFile);
    if (!stat.isFile()) {
      res.status(400).json({ error: 'Somente arquivos regulares podem ser visualizados.' });
      return;
    }

    const fileName = path.basename(targetFile);
    const media = getPreviewMime(fileName);
    if (!media) {
      res.status(415).json({
        error: 'Este tipo de arquivo não possui pré-visualização inline. Utilize o botão Baixar.',
      });
      return;
    }

    if (stat.size > MAX_PREVIEW_BYTES) {
      res.status(413).json({
        error: 'Arquivo muito grande para pré-visualização no navegador (máx. 50 MB). Utilize o download.',
      });
      return;
    }

    res.setHeader('Content-Type', media.mime);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'private, no-store');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'none'; img-src 'self' blob:; style-src 'unsafe-inline'; object-src 'self'"
    );
    res.setHeader('Content-Disposition', buildContentDisposition(fileName, 'inline'));
    res.setHeader('Content-Length', String(stat.size));

    logEngine.record({
      source: 'audit',
      level: 'info',
      username: req.user?.username,
      share: resolved.auditShareName,
      action: 'web.file_preview',
      message: `Visualização inline (${media.kind.toUpperCase()}) de "${fileName}" em [${resolved.auditShareName}].`,
    });

    const stream = fs.createReadStream(targetFile);
    stream.on('error', () => {
      if (!res.headersSent) {
        res.status(500).json({ error: 'Erro ao ler o arquivo para visualização.' });
      } else {
        res.end();
      }
    });
    stream.pipe(res);
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Erro ao visualizar arquivo.',
    });
  }
});

/**
 * Downloads a single file from an authorized share or delegated item.
 */
filesRouter.get('/download', async (req: AuthedRequest, res) => {
  try {
    await sweepExpiredSharesAndDelegations().catch(() => {});
    const shareId = String(req.query.shareId || '');
    const filePath = String(req.query.filePath || '');
    if (!filePath) {
      res.status(400).json({ error: 'Informe o arquivo para download.' });
      return;
    }

    const resolved = getShareAndAccess(req.user!, shareId);
    if (!resolved) {
      res.status(403).json({ error: 'Sem permissão para baixar arquivos deste compartilhamento.' });
      return;
    }

    let targetFile: string;
    if (resolved.singleFile) {
      if (path.basename(filePath) !== resolved.singleFile.name) {
        res.status(403).json({ error: 'Acesso restrito apenas ao arquivo compartilhado.' });
        return;
      }
      targetFile = resolved.singleFile.fullPath;
    } else {
      targetFile = resolvePathInShare(resolved.shareRoot, filePath);
    }

    if (!fs.existsSync(targetFile)) {
      res.status(404).json({ error: 'Arquivo não encontrado.' });
      return;
    }

    const stat = fs.lstatSync(targetFile);
    if (!stat.isFile()) {
      res.status(400).json({ error: 'Somente arquivos regulares podem ser baixados.' });
      return;
    }

    const fileName = path.basename(targetFile);
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Disposition', buildContentDisposition(fileName, 'attachment'));
    res.setHeader('Content-Length', String(stat.size));

    logEngine.record({
      source: 'audit',
      level: 'info',
      username: req.user?.username,
      share: resolved.auditShareName,
      action: 'web.file_download',
      message: `Download via Web de "${filePath}" (${stat.size} bytes) em [${resolved.auditShareName}].`,
    });

    const stream = fs.createReadStream(targetFile);
    stream.on('error', () => {
      if (!res.headersSent) {
        res.status(500).json({ error: 'Erro ao ler o arquivo para download.' });
      } else {
        res.end();
      }
    });
    stream.pipe(res);
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Erro ao baixar arquivo.',
    });
  }
});

/**
 * Lists minimal collaborator directory (username + fullName) for user-to-user sharing.
 */
filesRouter.get('/collaborators', (req: AuthedRequest, res) => {
  const state = stateStore.get();
  const me = req.user!.username;
  const map = new Map<string, CollaboratorOption>();

  for (const su of state.sambaUsers) {
    if (!su.enabled || su.username === me) continue;
    map.set(su.username, { username: su.username, fullName: su.fullName || su.username });
  }
  for (const pu of state.panelUsers) {
    if (!pu.active || pu.username === me) continue;
    if (!map.has(pu.username)) {
      map.set(pu.username, { username: pu.username, fullName: pu.fullName || pu.username });
    }
  }

  const collaborators = Array.from(map.values()).sort((a, b) =>
    a.fullName.localeCompare(b.fullName, 'pt-BR')
  );
  res.json({ collaborators });
});

/**
 * Lists delegated shares created by the current user (or all for admins) and shared with them.
 */
filesRouter.get('/delegations', async (req: AuthedRequest, res) => {
  await sweepExpiredSharesAndDelegations().catch(() => {});
  const state = stateStore.get();
  const user = req.user!;
  const nowMs = Date.now();
  const isAdmin =
    user.effectivePermissions.includes('rbac:manage') ||
    user.effectivePermissions.includes('shares:write');

  const allGrants = state.delegatedShares ?? [];
  const createdByMe = allGrants
    .filter((g) => g.active && (isAdmin || g.ownerUsername === user.username))
    .filter((g) => {
      const base = state.shares.find((s) => s.id === g.baseShareId);
      return isGrantCurrentlyActive(g, base, nowMs);
    })
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));

  const sharedWithMe = allGrants
    .filter((g) => g.active && g.targetUsername === user.username)
    .filter((g) => {
      const base = state.shares.find((s) => s.id === g.baseShareId);
      return isGrantCurrentlyActive(g, base, nowMs);
    })
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));

  res.json({ createdByMe, sharedWithMe });
});

/**
 * Creates a delegated (and optionally timed) share for another collaborator.
 * Allowed for ANY user who holds direct write access to the base share (no admin required!).
 */
filesRouter.post('/delegations', async (req: AuthedRequest, res) => {
  try {
    const user = req.user!;
    const body = req.body ?? {};
    const shareId = String(body.shareId || '').trim();
    const requestedType = String(body.itemType || 'share') as DelegatedItemType;
    const rawSubPath = typeof body.subPath === 'string' ? body.subPath.trim().replace(/^\/+|\/+$/g, '') : '';
    const targetUsername = String(body.targetUsername || '').trim().toLowerCase();
    const requestedAccess = body.access === 'write' ? 'write' : 'read';
    const note = typeof body.note === 'string' ? body.note.replace(/[\r\n]+/g, ' ').trim().slice(0, 140) : '';

    if (!['share', 'folder', 'file'].includes(requestedType)) {
      res.status(400).json({ error: 'Tipo de item inválido para compartilhamento.' });
      return;
    }

    if (!targetUsername || targetUsername === user.username) {
      res.status(400).json({ error: 'Selecione um colaborador diferente do seu próprio usuário.' });
      return;
    }

    const state = stateStore.get();
    const baseShare = state.shares.find((s) => s.id === shareId);
    if (!baseShare || !isShareCurrentlyActive(baseShare)) {
      res.status(404).json({ error: 'Compartilhamento base não encontrado ou inativo.' });
      return;
    }

    // Security check: only users with direct write access on the base share can delegate (prevents re-sharing escalation)
    const directAccess = resolveUserShareAccess(user, baseShare, state.sambaUsers, state.sambaGroups);
    if (directAccess !== 'write') {
      res.status(403).json({
        error: 'Apenas usuários com acesso de escrita na pasta principal podem compartilhá-la com outros colaboradores.',
      });
      return;
    }

    // Verify target user exists and is active
    const validTarget =
      state.sambaUsers.some((u) => u.username === targetUsername && u.enabled) ||
      state.panelUsers.some((u) => u.username === targetUsername && u.active);
    if (!validTarget) {
      res.status(404).json({ error: `Colaborador "${targetUsername}" não encontrado ou desativado.` });
      return;
    }

    const expiresAt = parseExpirationInput(body);
    const shareRoot = resolveConfinedPath(baseShare.path);
    if (!fs.existsSync(shareRoot)) {
      fs.mkdirSync(shareRoot, { recursive: true, mode: 0o770 });
    }

    let itemType: DelegatedItemType = requestedType;
    let normalizedSubPath = rawSubPath;
    let itemName = baseShare.name;
    let resolvedTargetPath = shareRoot;

    if (itemType === 'folder' && !normalizedSubPath) {
      itemType = 'share';
    }

    const isLexicallyInside = (candidate: string): boolean => {
      const normalizedRoot = shareRoot.endsWith(path.sep) ? shareRoot : `${shareRoot}${path.sep}`;
      return candidate.startsWith(normalizedRoot);
    };

    if (itemType === 'folder') {
      const candidatePath = path.resolve(shareRoot, normalizedSubPath);
      if (isLexicallyInside(candidatePath)) {
        try {
          if (fs.lstatSync(candidatePath).isSymbolicLink()) {
            res.status(403).json({ error: 'Compartilhamento de links simbólicos não é permitido.' });
            return;
          }
        } catch {
          // Non-existent path will be handled below
        }
      }
      resolvedTargetPath = resolvePathInShare(shareRoot, normalizedSubPath);
      if (!fs.existsSync(resolvedTargetPath) || !fs.lstatSync(resolvedTargetPath).isDirectory()) {
        res.status(404).json({ error: 'Subpasta selecionada não encontrada.' });
        return;
      }
      const realRoot = fs.realpathSync(shareRoot);
      normalizedSubPath = path.relative(realRoot, resolvedTargetPath).split(path.sep).join('/');
      itemName = path.basename(resolvedTargetPath);
    } else if (itemType === 'file') {
      if (!normalizedSubPath) {
        res.status(400).json({ error: 'Informe o caminho do arquivo a compartilhar.' });
        return;
      }
      const candidatePath = path.resolve(shareRoot, normalizedSubPath);
      if (isLexicallyInside(candidatePath)) {
        try {
          if (fs.lstatSync(candidatePath).isSymbolicLink()) {
            res.status(403).json({ error: 'Compartilhamento de links simbólicos não é permitido.' });
            return;
          }
        } catch {
          // Non-existent path will be handled below
        }
      }
      resolvedTargetPath = resolvePathInShare(shareRoot, normalizedSubPath);
      if (!fs.existsSync(resolvedTargetPath) || !fs.lstatSync(resolvedTargetPath).isFile()) {
        res.status(404).json({ error: 'Arquivo selecionado não encontrado.' });
        return;
      }
      const realRoot = fs.realpathSync(shareRoot);
      normalizedSubPath = path.relative(realRoot, resolvedTargetPath).split(path.sep).join('/');
      itemName = path.basename(resolvedTargetPath);
    } else {
      normalizedSubPath = '';
      itemName = baseShare.name;
    }

    const effectiveGrantAccess: 'read' | 'write' = itemType === 'file' ? 'read' : requestedAccess;
    const grantId = `dlg-${crypto.randomUUID().slice(0, 8)}`;

    const existingNames = new Set<string>([
      ...state.shares.map((s) => s.name.toLowerCase()),
      ...(state.delegatedShares ?? []).filter((g) => g.active).map((g) => g.sambaShareName.toLowerCase()),
    ]);

    const sambaShareName =
      itemType === 'share'
        ? baseShare.name
        : buildDelegatedSambaShareName(baseShare.name, itemName, grantId, existingNames);

    if (itemType === 'file') {
      materializeDelegatedFileStaging(grantId, resolvedTargetPath, itemName);
    }

    const grant: DelegatedShareGrant = {
      id: grantId,
      baseShareId: baseShare.id,
      baseShareName: baseShare.name,
      itemType,
      subPath: normalizedSubPath,
      itemName,
      sambaShareName,
      ownerUsername: user.username,
      targetUsername,
      access: effectiveGrantAccess,
      createdAt: new Date().toISOString(),
      expiresAt,
      active: true,
      note: note || undefined,
    };

    // Replace any duplicate active grant for the exact same target + item
    const replacedIds: string[] = [];
    stateStore.update((draft) => {
      for (const existing of draft.delegatedShares) {
        if (
          existing.active &&
          existing.baseShareId === grant.baseShareId &&
          existing.itemType === grant.itemType &&
          existing.subPath === grant.subPath &&
          existing.targetUsername === grant.targetUsername
        ) {
          existing.active = false;
          replacedIds.push(existing.id);
        }
      }
      draft.delegatedShares.push(grant);
    });

    for (const oldId of replacedIds) {
      cleanupDelegatedFileStaging(oldId);
    }

    const syncRes = await syncEffectiveSmbConfigAndAcls(user.username, {
      affectedShareIds: [baseShare.id],
    });

    logEngine.record({
      source: 'audit',
      level: 'audit',
      username: user.username,
      share: grant.sambaShareName,
      action: 'delegation.created',
      message: `Usuário "${user.username}" compartilhou "${grant.itemName}" (${grant.access === 'write' ? 'leitura/escrita' : 'somente leitura'}) com "${grant.targetUsername}"${grant.expiresAt ? ` até ${grant.expiresAt}` : ' (sem expiração)'} no Samba e na Web.`,
    });

    res.status(201).json({ grant, warning: syncRes.warning });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Erro ao criar compartilhamento para colaborador.',
    });
  }
});

/**
 * Revokes an active delegated share immediately in both Web and Samba.
 */
filesRouter.delete('/delegations/:id', async (req: AuthedRequest, res) => {
  const user = req.user!;
  const { id } = req.params;
  const state = stateStore.get();
  const grant = (state.delegatedShares ?? []).find((g) => g.id === id);

  if (!grant) {
    res.status(404).json({ error: 'Compartilhamento delegado não encontrado.' });
    return;
  }

  const isAdmin =
    user.effectivePermissions.includes('rbac:manage') ||
    user.effectivePermissions.includes('shares:write');
  if (grant.ownerUsername !== user.username && !isAdmin) {
    res.status(403).json({
      error: 'Apenas quem criou este compartilhamento ou um administrador pode revogá-lo.',
    });
    return;
  }

  if (grant.itemType === 'file') {
    cleanupDelegatedFileStaging(grant.id);
  }

  stateStore.update((draft) => {
    const found = draft.delegatedShares.find((g) => g.id === id);
    if (found) found.active = false;
  });

  const syncRes = await syncEffectiveSmbConfigAndAcls(user.username, {
    affectedShareIds: [grant.baseShareId],
    closeShareNames: [grant.sambaShareName],
    resetSubfolderTargets:
      grant.itemType === 'folder' && grant.subPath
        ? [{ baseShareId: grant.baseShareId, subPath: grant.subPath }]
        : undefined,
  });

  logEngine.record({
    source: 'audit',
    level: 'audit',
    username: user.username,
    share: grant.sambaShareName,
    action: 'delegation.revoked',
    message: `Compartilhamento de "${grant.itemName}" para "${grant.targetUsername}" foi revogado por "${user.username}" no Samba e na Web.`,
  });

  res.json({ ok: true, warning: syncRes.warning });
});

/**
 * Uploads a single file via raw binary stream into an authorized writable share.
 */
filesRouter.post('/upload', (req: AuthedRequest, res) => {
  const shareId = String(req.query.shareId || '');
  const subPath = typeof req.query.subPath === 'string' ? req.query.subPath : '';
  const rawNameHeader = req.headers['x-file-name'];

  if (typeof rawNameHeader !== 'string' || !rawNameHeader.trim()) {
    res.status(400).json({ error: 'Cabeçalho X-File-Name ausente.' });
    return;
  }

  let fileName: string;
  try {
    fileName = sanitizeFileName(decodeURIComponent(rawNameHeader));
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Nome de arquivo inválido.',
    });
    return;
  }

  const resolved = getShareAndAccess(req.user!, shareId);
  if (!resolved) {
    res.status(403).json({ error: 'Sem permissão para acessar este compartilhamento.' });
    return;
  }
  if (resolved.access !== 'write' || resolved.singleFile) {
    res.status(403).json({
      error: `Este compartilhamento é somente leitura para o usuário "${req.user?.username}".`,
    });
    return;
  }

  let targetDir: string;
  let finalPath: string;
  try {
    targetDir = resolvePathInShare(resolved.shareRoot, subPath);
    if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
      res.status(404).json({ error: 'Diretório de destino não encontrado.' });
      return;
    }
    const relTarget = subPath ? `${subPath.replace(/\/+$/, '')}/${fileName}` : fileName;
    finalPath = resolvePathInShare(resolved.shareRoot, relTarget);
    if (fs.existsSync(finalPath) && fs.lstatSync(finalPath).isDirectory()) {
      res.status(409).json({
        error: `Já existe uma pasta com o nome "${fileName}" neste diretório.`,
      });
      return;
    }
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Destino de upload inválido.',
    });
    return;
  }

  const contentLengthHeader = Number(req.headers['content-length'] || 0);
  if (Number.isFinite(contentLengthHeader) && contentLengthHeader > MAX_UPLOAD_BYTES) {
    res.status(413).json({ error: 'Arquivo excede o limite máximo de 100 MB por envio.' });
    return;
  }

  const tmpPath = path.join(targetDir, `.sambaguard-upload-${crypto.randomUUID()}.tmp`);
  const writeStream = fs.createWriteStream(tmpPath, { mode: 0o660 });

  let totalBytes = 0;
  let failed = false;

  const cleanup = () => {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup errors
    }
  };

  const fail = (status: number, message: string) => {
    if (failed) return;
    failed = true;
    req.unpipe(writeStream);
    writeStream.destroy();
    cleanup();
    if (!res.headersSent) {
      res.status(status).json({ error: message });
    }
  };

  req.on('data', (chunk: Buffer) => {
    totalBytes += chunk.length;
    if (totalBytes > MAX_UPLOAD_BYTES) {
      fail(413, 'Arquivo excede o limite máximo de 100 MB por envio.');
    }
  });

  req.on('aborted', () => {
    fail(499, 'Envio cancelado pelo cliente.');
  });

  req.on('error', () => {
    fail(500, 'Erro de transmissão durante o envio do arquivo.');
  });

  writeStream.on('error', () => {
    fail(500, 'Erro ao gravar arquivo no diretório do compartilhamento.');
  });

  writeStream.on('finish', () => {
    if (failed) return;
    try {
      fs.renameSync(tmpPath, finalPath);
      const stat = fs.statSync(finalPath);
      const realRoot = fs.realpathSync(resolved.shareRoot);
      const rel = path.relative(realRoot, finalPath).split(path.sep).join('/');

      logEngine.record({
        source: 'audit',
        level: 'audit',
        username: req.user?.username,
        share: resolved.auditShareName,
        action: 'web.file_upload',
        message: `Arquivo "${rel}" (${stat.size} bytes) enviado via Web para [${resolved.auditShareName}].`,
      });

      res.status(201).json({
        entry: {
          name: fileName,
          relativePath: rel,
          isDirectory: false,
          sizeBytes: stat.size,
          modifiedAt: stat.mtime.toISOString(),
          previewKind: detectPreviewKind(fileName),
        } satisfies WebFileEntry,
      });
    } catch {
      cleanup();
      res.status(500).json({ error: 'Não foi possível finalizar a gravação do arquivo.' });
    }
  });

  req.pipe(writeStream);
});

/**
 * Creates a subfolder inside a writable share.
 */
filesRouter.post('/mkdir', (req: AuthedRequest, res) => {
  try {
    const shareId = String(req.body?.shareId || '');
    const subPath = typeof req.body?.subPath === 'string' ? req.body.subPath : '';
    const folderName = sanitizeFileName(String(req.body?.name || ''));

    const resolved = getShareAndAccess(req.user!, shareId);
    if (!resolved) {
      res.status(403).json({ error: 'Sem permissão para acessar este compartilhamento.' });
      return;
    }
    if (resolved.access !== 'write' || resolved.singleFile) {
      res.status(403).json({ error: 'Compartilhamento somente leitura.' });
      return;
    }

    const relTarget = subPath ? `${subPath.replace(/\/+$/, '')}/${folderName}` : folderName;
    const newDir = resolvePathInShare(resolved.shareRoot, relTarget);
    if (fs.existsSync(newDir)) {
      res.status(409).json({ error: `A pasta "${folderName}" já existe aqui.` });
      return;
    }

    fs.mkdirSync(newDir, { mode: 0o770 });
    const stat = fs.statSync(newDir);
    const realRoot = fs.realpathSync(resolved.shareRoot);
    const rel = path.relative(realRoot, newDir).split(path.sep).join('/');

    logEngine.record({
      source: 'audit',
      level: 'audit',
      username: req.user?.username,
      share: resolved.auditShareName,
      action: 'web.folder_created',
      message: `Subpasta "${rel}" criada via Web em [${resolved.auditShareName}].`,
    });

    res.status(201).json({
      entry: {
        name: folderName,
        relativePath: rel,
        isDirectory: true,
        sizeBytes: stat.size,
        modifiedAt: stat.mtime.toISOString(),
        previewKind: null,
      } satisfies WebFileEntry,
    });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Erro ao criar pasta.',
    });
  }
});

/**
 * Deletes a file or empty folder inside a writable share.
 */
filesRouter.delete('/item', (req: AuthedRequest, res) => {
  try {
    const shareId = String(req.query.shareId || '');
    const itemPath = String(req.query.itemPath || '');
    if (!itemPath) {
      res.status(400).json({ error: 'Informe o item a remover.' });
      return;
    }

    const resolved = getShareAndAccess(req.user!, shareId);
    if (!resolved) {
      res.status(403).json({ error: 'Sem permissão para acessar este compartilhamento.' });
      return;
    }
    if (resolved.access !== 'write' || resolved.singleFile) {
      res.status(403).json({ error: 'Compartilhamento somente leitura.' });
      return;
    }

    const realRoot = fs.realpathSync(resolved.shareRoot);
    if (itemPath.includes('\0') || itemPath.includes('\\')) {
      res.status(400).json({ error: 'Caminho inválido.' });
      return;
    }
    const rawCandidate = path.resolve(realRoot, itemPath.replace(/^\/+/, ''));
    if (rawCandidate !== realRoot && !rawCandidate.startsWith(realRoot + path.sep)) {
      res.status(403).json({ error: 'Acesso negado: caminho fora do compartilhamento.' });
      return;
    }
    if (fs.existsSync(rawCandidate) && fs.lstatSync(rawCandidate).isSymbolicLink()) {
      res.status(403).json({ error: 'Não é permitido remover links simbólicos via Web.' });
      return;
    }

    const target = resolvePathInShare(resolved.shareRoot, itemPath);
    if (target === realRoot) {
      res.status(400).json({ error: 'Não é permitido remover a pasta raiz do compartilhamento.' });
      return;
    }
    if (!fs.existsSync(target)) {
      res.status(404).json({ error: 'Arquivo ou pasta não encontrado.' });
      return;
    }

    const stat = fs.lstatSync(target);
    if (stat.isDirectory()) {
      const contents = fs.readdirSync(target);
      if (contents.length > 0) {
        res.status(400).json({
          error: 'A pasta não está vazia. Remova os arquivos internos antes de excluí-la.',
        });
        return;
      }
      fs.rmdirSync(target);
    } else {
      fs.unlinkSync(target);
    }

    logEngine.record({
      source: 'audit',
      level: 'warn',
      username: req.user?.username,
      share: resolved.auditShareName,
      action: 'web.item_deleted',
      message: `Item "${itemPath}" removido via Web de [${resolved.auditShareName}].`,
    });

    res.json({ ok: true });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Erro ao remover item.',
    });
  }
});
