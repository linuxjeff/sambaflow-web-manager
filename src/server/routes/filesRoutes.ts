import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Router } from 'express';
import type {
  AuthenticatedUser,
  SambaGroup,
  SambaShare,
  SambaUserAccount,
  WebFileEntry,
  WebShareAccessLevel,
  WebShareSummary,
} from '../../shared/types.ts';
import { type AuthedRequest, requireAuth, requirePermission } from '../auth/session.ts';
import { stateStore } from '../db/store.ts';
import { resolveConfinedPath } from '../samba/directoryManager.ts';
import { logEngine } from '../samba/logWatcher.ts';

export const filesRouter = Router();

filesRouter.use(requireAuth);
filesRouter.use(requirePermission('files:access'));

const MAX_UPLOAD_BYTES = 100 * 1024 * 1024; // 100 MB per file

/**
 * Resolves the effective web file access level ('none' | 'read' | 'write')
 * for an authenticated user on a given Samba share.
 */
export function resolveUserShareAccess(
  user: AuthenticatedUser,
  share: SambaShare,
  sambaUsers: SambaUserAccount[],
  sambaGroups: SambaGroup[]
): WebShareAccessLevel {
  if (!share.enabled) return 'none';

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

function getShareAndAccess(
  user: AuthenticatedUser,
  shareId: string
): { share: SambaShare; access: 'read' | 'write'; shareRoot: string } | null {
  const state = stateStore.get();
  const share = state.shares.find((s) => s.id === shareId);
  if (!share) return null;

  const access = resolveUserShareAccess(user, share, state.sambaUsers, state.sambaGroups);
  if (access === 'none') return null;

  const shareRoot = resolveConfinedPath(share.path);
  if (!fs.existsSync(shareRoot)) {
    fs.mkdirSync(shareRoot, { recursive: true, mode: 0o770 });
  }
  return { share, access, shareRoot };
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

function buildContentDisposition(filename: string): string {
  const asciiFallback = filename.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
  const encodedUtf8 = encodeURIComponent(filename);
  return `attachment; filename="${asciiFallback}"; filename*=UTF-8''${encodedUtf8}`;
}

/**
 * Lists all shares accessible to the logged-in user via Web.
 */
filesRouter.get('/shares', (req: AuthedRequest, res) => {
  const state = stateStore.get();
  const user = req.user!;
  const accessible: WebShareSummary[] = [];

  for (const share of state.shares) {
    const access = resolveUserShareAccess(user, share, state.sambaUsers, state.sambaGroups);
    if (access !== 'none') {
      accessible.push({
        id: share.id,
        name: share.name,
        comment: share.comment,
        readOnly: share.readOnly || access === 'read',
        access,
      });
    }
  }

  res.json({ shares: accessible });
});

/**
 * Lists files and folders inside a share (optionally in a subdirectory).
 */
filesRouter.get('/list', (req: AuthedRequest, res) => {
  try {
    const shareId = String(req.query.shareId || '');
    const subPath = typeof req.query.subPath === 'string' ? req.query.subPath : '';
    const resolved = getShareAndAccess(req.user!, shareId);
    if (!resolved) {
      res.status(403).json({ error: 'Você não tem permissão para acessar este compartilhamento.' });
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
      if (dirent.name.startsWith('.sambaguard-upload-')) continue;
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
      });
    }

    entries.sort((a, b) => {
      if (a.isDirectory !== b.isDirectory) return a.isDirectory ? -1 : 1;
      return a.name.localeCompare(b.name, 'pt-BR');
    });

    const currentSubPath = path.relative(realRoot, targetDir).split(path.sep).join('/');

    res.json({
      share: {
        id: resolved.share.id,
        name: resolved.share.name,
        comment: resolved.share.comment,
        readOnly: resolved.share.readOnly || resolved.access === 'read',
        access: resolved.access,
      },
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
 * Downloads a single file from an authorized share.
 */
filesRouter.get('/download', (req: AuthedRequest, res) => {
  try {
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

    const targetFile = resolvePathInShare(resolved.shareRoot, filePath);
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
    res.setHeader('Content-Disposition', buildContentDisposition(fileName));
    res.setHeader('Content-Length', String(stat.size));

    logEngine.record({
      source: 'audit',
      level: 'info',
      username: req.user?.username,
      share: resolved.share.name,
      action: 'web.file_download',
      message: `Download via Web de "${filePath}" (${stat.size} bytes) em [${resolved.share.name}].`,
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
 * Uploads a single file via raw binary stream into an authorized writable share.
 * Query params: shareId, subPath (optional)
 * Header: X-File-Name (URI-encoded UTF-8 filename)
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
  if (resolved.access !== 'write') {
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
        share: resolved.share.name,
        action: 'web.file_upload',
        message: `Arquivo "${rel}" (${stat.size} bytes) enviado via Web para [${resolved.share.name}].`,
      });

      res.status(201).json({
        entry: {
          name: fileName,
          relativePath: rel,
          isDirectory: false,
          sizeBytes: stat.size,
          modifiedAt: stat.mtime.toISOString(),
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
    if (resolved.access !== 'write') {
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
      share: resolved.share.name,
      action: 'web.folder_created',
      message: `Subpasta "${rel}" criada via Web em [${resolved.share.name}].`,
    });

    res.status(201).json({
      entry: {
        name: folderName,
        relativePath: rel,
        isDirectory: true,
        sizeBytes: stat.size,
        modifiedAt: stat.mtime.toISOString(),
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
    if (resolved.access !== 'write') {
      res.status(403).json({ error: 'Compartilhamento somente leitura.' });
      return;
    }

    const realRoot = fs.realpathSync(resolved.shareRoot);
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
      share: resolved.share.name,
      action: 'web.item_deleted',
      message: `Item "${itemPath}" removido via Web de [${resolved.share.name}].`,
    });

    res.json({ ok: true });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Erro ao remover item.',
    });
  }
});
