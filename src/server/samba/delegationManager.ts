import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { DelegatedShareGrant, SambaShare } from '../../shared/types.ts';
import { serverConfig } from '../config.ts';
import { type PersistedState, stateStore } from '../db/store.ts';
import { logEngine } from './logWatcher.ts';
import { reloadSmbdService, syncOsShareDirectory } from './osProvisioner.ts';
import { writeSmbConf } from './smbConfParser.ts';

const RESERVED_SHARE_NAMES = new Set(['global', 'homes', 'printers', 'print$', 'ipc$']);
const SAFE_NAME_CHUNK_RE = /[^a-zA-Z0-9._-]+/g;

export function isTimestampExpired(expiresAt?: string | null, nowMs = Date.now()): boolean {
  if (!expiresAt) return false;
  const parsed = Date.parse(expiresAt);
  if (!Number.isFinite(parsed)) return false;
  return parsed <= nowMs;
}

export function isShareCurrentlyActive(share: SambaShare, nowMs = Date.now()): boolean {
  return Boolean(share.enabled && !isTimestampExpired(share.expiresAt, nowMs));
}

export function isGrantCurrentlyActive(
  grant: DelegatedShareGrant,
  baseShare: SambaShare | undefined,
  nowMs = Date.now()
): boolean {
  if (!grant.active) return false;
  if (!baseShare || !isShareCurrentlyActive(baseShare, nowMs)) return false;
  return !isTimestampExpired(grant.expiresAt, nowMs);
}

export function getDelegatedStagingRoot(): string {
  return path.join(path.resolve(serverConfig.shareRootPath), '.delegated');
}

export function buildDelegatedFileDir(grantId: string): string {
  const safeId = grantId.replace(/[^a-zA-Z0-9_-]/g, '');
  if (!safeId) throw new Error('Identificador de delegação inválido.');
  return path.join(getDelegatedStagingRoot(), safeId);
}

export function materializeDelegatedFileStaging(
  grantId: string,
  sourceFilePath: string,
  fileName: string
): string {
  const dir = buildDelegatedFileDir(grantId);
  fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
  const targetPath = path.join(dir, fileName);
  if (fs.existsSync(targetPath)) {
    fs.unlinkSync(targetPath);
  }
  try {
    // Prefer hardlink on same filesystem (zero extra space, instant updates, works with Samba)
    fs.linkSync(sourceFilePath, targetPath);
  } catch {
    // Cross-device fallback
    fs.copyFileSync(sourceFilePath, targetPath);
  }
  return dir;
}

export function cleanupDelegatedFileStaging(grantId: string): void {
  try {
    const dir = buildDelegatedFileDir(grantId);
    if (fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  } catch {
    // Non-fatal cleanup error
  }
}

export function buildDelegatedSambaShareName(
  baseName: string,
  itemName: string,
  grantId: string,
  existingNames: Set<string>
): string {
  const cleanBase = baseName.replace(SAFE_NAME_CHUNK_RE, '-').replace(/^-+|-+$/g, '').slice(0, 14) || 'pasta';
  const cleanItem = itemName.replace(SAFE_NAME_CHUNK_RE, '-').replace(/^-+|-+$/g, '').slice(0, 20) || 'item';
  const suffix = grantId.replace(/[^a-zA-Z0-9]/g, '').slice(-5) || crypto.randomBytes(2).toString('hex');

  let candidate = `${cleanBase}-${cleanItem}-${suffix}`.slice(0, 48);
  let counter = 1;
  while (
    existingNames.has(candidate.toLowerCase()) ||
    RESERVED_SHARE_NAMES.has(candidate.toLowerCase())
  ) {
    candidate = `${cleanBase}-${suffix}-${counter}`.slice(0, 48);
    counter += 1;
  }
  return candidate;
}

function resolveConfinedSubPath(baseSharePath: string, subPath: string): string | null {
  try {
    const realRoot = fs.realpathSync(baseSharePath);
    if (!subPath) return realRoot;
    const trimmed = subPath.replace(/^\/+/, '');
    const candidate = path.resolve(realRoot, trimmed);
    if (candidate !== realRoot && !candidate.startsWith(realRoot + path.sep)) {
      return null;
    }
    if (!fs.existsSync(candidate)) return null;
    const realTarget = fs.realpathSync(candidate);
    if (realTarget !== realRoot && !realTarget.startsWith(realRoot + path.sep)) {
      return null;
    }
    return realTarget;
  } catch {
    return null;
  }
}

/**
 * Produces the complete list of SambaShare definitions for smb.conf serialization,
 * automatically disabling expired base shares and merging active non-expired
 * collaborator delegations (both full-share grants and dedicated subfolder/file shares).
 */
export function getEffectiveSmbShares(
  state: PersistedState,
  nowMs = Date.now()
): SambaShare[] {
  const shareMap = new Map<string, SambaShare>();
  const effectiveShares: SambaShare[] = [];

  for (const share of state.shares) {
    const active = isShareCurrentlyActive(share, nowMs);
    const cloned: SambaShare = {
      ...share,
      enabled: active,
      validUsers: [...share.validUsers],
      writeList: [...share.writeList],
      readList: [...share.readList],
      adminUsers: [...share.adminUsers],
      vfsObjects: [...share.vfsObjects],
    };
    shareMap.set(share.id, cloned);
    effectiveShares.push(cloned);
  }

  for (const grant of state.delegatedShares ?? []) {
    const base = shareMap.get(grant.baseShareId);
    if (!isGrantCurrentlyActive(grant, base, nowMs) || !base) continue;

    if (grant.itemType === 'share' && !grant.subPath) {
      // Merge directly into the base Samba share
      if (base.validUsers.length > 0 && !base.validUsers.includes(grant.targetUsername)) {
        base.validUsers.push(grant.targetUsername);
      }

      if (grant.access === 'write') {
        if (!base.writeList.includes(grant.targetUsername)) {
          base.writeList.push(grant.targetUsername);
        }
        base.readList = base.readList.filter((u) => u !== grant.targetUsername);
      } else {
        // Only add to readList if user isn't already granted write/admin on the base share
        const alreadyWritable =
          base.writeList.includes(grant.targetUsername) ||
          base.adminUsers.includes(grant.targetUsername);
        if (!alreadyWritable && !base.readList.includes(grant.targetUsername)) {
          base.readList.push(grant.targetUsername);
        }
      }
      continue;
    }

    // Subfolder or single-file delegation -> dedicated Samba share section
    let shareDirPath: string | null = null;
    if (grant.itemType === 'folder') {
      const resolved = resolveConfinedSubPath(base.path, grant.subPath);
      if (resolved && fs.statSync(resolved).isDirectory()) {
        shareDirPath = resolved;
      }
    } else if (grant.itemType === 'file') {
      const stagedDir = buildDelegatedFileDir(grant.id);
      if (fs.existsSync(stagedDir) && fs.statSync(stagedDir).isDirectory()) {
        shareDirPath = stagedDir;
      }
    }

    if (!shareDirPath) continue;

    const expiryTag = grant.expiresAt
      ? `até ${new Date(grant.expiresAt).toLocaleString('pt-BR', { dateStyle: 'short', timeStyle: 'short' })}`
      : 'delegado';

    effectiveShares.push({
      id: `vshare-${grant.id}`,
      name: grant.sambaShareName,
      path: shareDirPath,
      comment: `Compartilhado por ${grant.ownerUsername} (${expiryTag})`,
      browseable: true,
      readOnly: grant.access !== 'write',
      guestOk: false,
      validUsers: Array.from(new Set([grant.targetUsername, grant.ownerUsername])),
      writeList: grant.access === 'write' ? [grant.targetUsername] : [],
      readList: grant.access === 'read' ? [grant.targetUsername] : [],
      adminUsers: [],
      createMask: base.createMask,
      directoryMask: base.directoryMask,
      forceGroup: base.forceGroup,
      inheritAcls: base.inheritAcls,
      vfsObjects: [...base.vfsObjects],
      enabled: true,
      expiresAt: grant.expiresAt,
      updatedAt: grant.createdAt,
    });
  }

  return effectiveShares;
}

export async function syncEffectiveSmbConfigAndAcls(
  actorUsername: string,
  options: {
    affectedShareIds?: string[];
    closeShareNames?: string[];
    resetSubfolderTargets?: Array<{ baseShareId: string; subPath: string }>;
  } = {}
): Promise<{ warning?: string }> {
  const state = stateStore.get();
  const effectiveShares = getEffectiveSmbShares(state);
  writeSmbConf(state.globalConfig, effectiveShares);

  const warnings: string[] = [];

  if (serverConfig.mode === 'system') {
    const affectedSet = options.affectedShareIds ? new Set(options.affectedShareIds) : null;
    for (const share of effectiveShares) {
      if (affectedSet && !affectedSet.has(share.id) && !share.id.startsWith('vshare-')) {
        continue;
      }
      if (share.enabled || (affectedSet && affectedSet.has(share.id))) {
        const res = await syncOsShareDirectory(share, actorUsername);
        if (res.warning) warnings.push(res.warning);
      }
    }

    // Reset POSIX ACLs on any revoked/expired delegated subfolder back to base share principals
    for (const target of options.resetSubfolderTargets ?? []) {
      const base = effectiveShares.find((s) => s.id === target.baseShareId);
      if (!base) continue;
      const resolvedSub = resolveConfinedSubPath(base.path, target.subPath);
      if (resolvedSub && fs.existsSync(resolvedSub) && fs.statSync(resolvedSub).isDirectory()) {
        const res = await syncOsShareDirectory({ ...base, path: resolvedSub }, actorUsername);
        if (res.warning) warnings.push(res.warning);
      }
    }

    const reloadRes = await reloadSmbdService(actorUsername, options.closeShareNames);
    if (reloadRes.warning) warnings.push(reloadRes.warning);
  }

  return { warning: warnings.join(' ') || undefined };
}

/**
 * Checks for expired base SambaShares and DelegatedShareGrants, deactivates them,
 * cleans up staged file links, rewrites smb.conf, refreshes Linux ACLs, and closes
 * active SMB connections for the expired shares.
 */
export async function sweepExpiredSharesAndDelegations(): Promise<number> {
  const nowMs = Date.now();
  const state = stateStore.get();

  const expiredBaseShares = state.shares.filter(
    (s) => s.enabled && isTimestampExpired(s.expiresAt, nowMs)
  );
  const expiredGrants = (state.delegatedShares ?? []).filter(
    (g) => g.active && isTimestampExpired(g.expiresAt, nowMs)
  );

  if (expiredBaseShares.length === 0 && expiredGrants.length === 0) {
    return 0;
  }

  const expiredShareIds = new Set(expiredBaseShares.map((s) => s.id));
  const expiredGrantIds = new Set(expiredGrants.map((g) => g.id));
  const closeShareNames = new Set<string>();
  const affectedBaseShareIds = new Set<string>();

  const resetSubfolderTargets: Array<{ baseShareId: string; subPath: string }> = [];
  for (const s of expiredBaseShares) {
    closeShareNames.add(s.name);
    affectedBaseShareIds.add(s.id);
  }
  for (const g of expiredGrants) {
    closeShareNames.add(g.sambaShareName);
    affectedBaseShareIds.add(g.baseShareId);
    if (g.itemType === 'file') {
      cleanupDelegatedFileStaging(g.id);
    } else if (g.itemType === 'folder' && g.subPath) {
      resetSubfolderTargets.push({ baseShareId: g.baseShareId, subPath: g.subPath });
    }
  }

  stateStore.update((draft) => {
    for (const share of draft.shares) {
      if (expiredShareIds.has(share.id)) {
        share.enabled = false;
        share.updatedAt = new Date(nowMs).toISOString();
      }
    }
    for (const grant of draft.delegatedShares) {
      if (expiredGrantIds.has(grant.id)) {
        grant.active = false;
      }
    }
  });

  await syncEffectiveSmbConfigAndAcls('system-scheduler', {
    affectedShareIds: Array.from(affectedBaseShareIds),
    closeShareNames: Array.from(closeShareNames),
    resetSubfolderTargets,
  });

  for (const s of expiredBaseShares) {
    logEngine.record({
      source: 'smbd',
      level: 'audit',
      share: s.name,
      action: 'share.expired',
      message: `Compartilhamento [${s.name}] expirou automaticamente e foi desativado no Samba e na Web.`,
    });
  }

  for (const g of expiredGrants) {
    logEngine.record({
      source: 'audit',
      level: 'audit',
      username: g.ownerUsername,
      share: g.sambaShareName,
      action: 'delegation.expired',
      message: `Compartilhamento temporário de "${g.itemName}" para "${g.targetUsername}" expirou e foi revogado no Samba e na Web.`,
    });
  }

  return expiredBaseShares.length + expiredGrants.length;
}

let schedulerTimer: NodeJS.Timeout | null = null;

export function startShareExpirationScheduler(): void {
  if (schedulerTimer) return;
  void sweepExpiredSharesAndDelegations().catch(() => {
    // Non-fatal boot sweep error
  });
  schedulerTimer = setInterval(() => {
    void sweepExpiredSharesAndDelegations().catch(() => {
      // Non-fatal periodic sweep error
    });
  }, 30_000);
  schedulerTimer.unref();
}
