import fs from 'node:fs';
import path from 'node:path';
import type { DirectoryEntry } from '../../shared/types.ts';
import { serverConfig } from '../config.ts';
import { stateStore } from '../db/store.ts';
import { applyOsDirectoryPermissions } from './osProvisioner.ts';

const ENTRY_NAME_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const POSIX_NAME_RE = /^[a-z_][a-z0-9._-]{1,31}$/;
const MODE_OCTAL_RE = /^[0-7]{4}$/;

/**
 * Resolves a user-supplied relative or absolute path strictly inside shareRootPath.
 * Blocks path traversal ("..", symlinks escaping root, null bytes).
 */
export function resolveConfinedPath(inputPath?: string): string {
  const baseDir = path.resolve(serverConfig.shareRootPath);
  if (!inputPath || inputPath === '/' || inputPath === '.') {
    return baseDir;
  }
  if (inputPath.includes('\0')) {
    throw new Error('Caminho inválido.');
  }

  const candidate = path.isAbsolute(inputPath)
    ? path.resolve(inputPath)
    : path.resolve(baseDir, inputPath.replace(/^\/+/, ''));

  if (candidate !== baseDir && !candidate.startsWith(baseDir + path.sep)) {
    throw new Error(`Acesso negado: o diretório precisa estar contido em ${baseDir}.`);
  }

  // If path exists, verify realpath doesn't escape via symlink
  if (fs.existsSync(candidate)) {
    const realBase = fs.realpathSync(baseDir);
    const realTarget = fs.realpathSync(candidate);
    if (realTarget !== realBase && !realTarget.startsWith(realBase + path.sep)) {
      throw new Error('Link simbólico fora da raiz permitida bloqueado.');
    }
  }

  return candidate;
}

export function formatSymbolicMode(modeOctal: string, isDir: boolean): string {
  const num = parseInt(modeOctal, 8);
  const perms = num & 0o777;
  const bits = [
    perms & 0o400 ? 'r' : '-',
    perms & 0o200 ? 'w' : '-',
    perms & 0o100 ? (num & 0o4000 ? 's' : 'x') : num & 0o4000 ? 'S' : '-',
    perms & 0o040 ? 'r' : '-',
    perms & 0o020 ? 'w' : '-',
    perms & 0o010 ? (num & 0o2000 ? 's' : 'x') : num & 0o2000 ? 'S' : '-',
    perms & 0o004 ? 'r' : '-',
    perms & 0o002 ? 'w' : '-',
    perms & 0o001 ? (num & 0o1000 ? 't' : 'x') : num & 0o1000 ? 'T' : '-',
  ].join('');
  return `${isDir ? 'd' : '-'}${bits}`;
}

export function listDirectory(requestedPath?: string): {
  rootPath: string;
  currentPath: string;
  relativePath: string;
  entries: DirectoryEntry[];
} {
  const baseDir = path.resolve(serverConfig.shareRootPath);
  fs.mkdirSync(baseDir, { recursive: true });
  const targetDir = resolveConfinedPath(requestedPath);

  if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
    throw new Error('Diretório não encontrado.');
  }

  const state = stateStore.get();
  const dirents = fs.readdirSync(targetDir, { withFileTypes: true });
  const entries: DirectoryEntry[] = [];

  for (const dirent of dirents) {
    if (dirent.name === '.delegated') continue;
    const fullPath = path.join(targetDir, dirent.name);
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(fullPath);
    } catch {
      continue;
    }

    const storedMeta = state.directoryMeta[fullPath];
    const modeOctal =
      storedMeta?.modeOctal ?? (stat.mode & 0o7777).toString(8).padStart(4, '0');
    const owner = storedMeta?.owner ?? 'root';
    const group = storedMeta?.group ?? 'sambashare';
    const rel = path.relative(baseDir, fullPath) || '.';

    const linkedShares = state.shares
      .filter((s) => path.resolve(s.path) === path.resolve(fullPath))
      .map((s) => s.name);

    entries.push({
      name: dirent.name,
      path: fullPath,
      relativePath: rel,
      isDirectory: stat.isDirectory(),
      sizeBytes: stat.size,
      modeOctal,
      modeSymbolic: formatSymbolicMode(modeOctal, stat.isDirectory()),
      owner,
      group,
      modifiedAt: stat.mtime.toISOString(),
      linkedShares,
    });
  }

  entries.sort((a, b) => {
    if (a.isDirectory !== b.isDirectory) return a.isDirectory ? -1 : 1;
    return a.name.localeCompare(b.name);
  });

  return {
    rootPath: baseDir,
    currentPath: targetDir,
    relativePath: path.relative(baseDir, targetDir) || '',
    entries,
  };
}

export function createSubdirectory(
  parentPath: string | undefined,
  folderName: string,
  modeOctal = '0770',
  owner = 'root',
  group = 'sambashare'
): DirectoryEntry {
  const cleanName = folderName.trim();
  if (!ENTRY_NAME_RE.test(cleanName) || cleanName === '.' || cleanName === '..') {
    throw new Error('Nome de pasta inválido. Use apenas letras, números, ".", "_" ou "-".');
  }
  if (!MODE_OCTAL_RE.test(modeOctal)) {
    throw new Error('Modo octal inválido. Exemplo válido: 0770 ou 2775.');
  }
  if (!POSIX_NAME_RE.test(owner) || !POSIX_NAME_RE.test(group)) {
    throw new Error('Proprietário ou grupo POSIX inválido.');
  }

  const parentDir = resolveConfinedPath(parentPath);
  const newPath = resolveConfinedPath(path.join(parentDir, cleanName));

  if (fs.existsSync(newPath)) {
    throw new Error(`O diretório "${cleanName}" já existe neste caminho.`);
  }

  fs.mkdirSync(newPath, { mode: parseInt(modeOctal, 8) & 0o777 });
  try {
    fs.chmodSync(newPath, parseInt(modeOctal, 8) & 0o777);
  } catch {
    // Non-fatal in constrained filesystems
  }

  stateStore.update((draft) => {
    draft.directoryMeta[newPath] = { owner, group, modeOctal };
  });

  const stat = fs.statSync(newPath);
  const baseDir = path.resolve(serverConfig.shareRootPath);

  return {
    name: cleanName,
    path: newPath,
    relativePath: path.relative(baseDir, newPath),
    isDirectory: true,
    sizeBytes: stat.size,
    modeOctal,
    modeSymbolic: formatSymbolicMode(modeOctal, true),
    owner,
    group,
    modifiedAt: stat.mtime.toISOString(),
    linkedShares: [],
  };
}

export async function updateDirectoryPermissions(
  targetPath: string,
  payload: { modeOctal: string; owner: string; group: string },
  actor?: string
): Promise<{ path: string; modeOctal: string; modeSymbolic: string; owner: string; group: string }> {
  const resolved = resolveConfinedPath(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error('Caminho não encontrado.');
  }
  if (fs.lstatSync(resolved).isSymbolicLink()) {
    throw new Error('Alteração de permissões em links simbólicos não é permitida.');
  }

  const modeOctal = payload.modeOctal.trim();
  const owner = payload.owner.trim();
  const group = payload.group.trim();

  if (!MODE_OCTAL_RE.test(modeOctal)) {
    throw new Error('Modo octal inválido (ex.: 0770, 0755, 2770).');
  }
  if (!POSIX_NAME_RE.test(owner) || !POSIX_NAME_RE.test(group)) {
    throw new Error('Proprietário ou grupo POSIX inválido.');
  }

  if (serverConfig.mode === 'system') {
    const osResult = await applyOsDirectoryPermissions(resolved, modeOctal, owner, group, actor);
    if (!osResult.ok) {
      throw new Error(osResult.warning || 'Não foi possível aplicar permissões POSIX no Linux.');
    }
  } else {
    try {
      fs.chmodSync(resolved, parseInt(modeOctal, 8) & 0o777);
    } catch {
      // Ignore permission bits unsupported on container FS
    }
  }

  stateStore.update((draft) => {
    draft.directoryMeta[resolved] = { owner, group, modeOctal };
  });

  const isDir = fs.statSync(resolved).isDirectory();
  return {
    path: resolved,
    modeOctal,
    modeSymbolic: formatSymbolicMode(modeOctal, isDir),
    owner,
    group,
  };
}
