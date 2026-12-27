import crypto from 'node:crypto';
import fs from 'node:fs';
import { Router } from 'express';
import type { SambaShare } from '../../shared/types.ts';
import {
  DEFAULT_PASSWORD_MAX_AGE_DAYS,
  hashPassword,
  sanitizePasswordMaxAgeDays,
  validatePasswordStrength,
} from '../auth/password.ts';
import { type AuthedRequest, requireAuth, requirePermission, revokeSessionsForUser } from '../auth/session.ts';
import { clearTwoFactorTransientStateForUser } from '../auth/totp.ts';
import { stateStore } from '../db/store.ts';
import {
  cleanupDelegatedFileStaging,
  getEffectiveSmbShares,
} from '../samba/delegationManager.ts';
import { resolveConfinedPath } from '../samba/directoryManager.ts';
import { logEngine } from '../samba/logWatcher.ts';
import {
  deleteOsSambaUser,
  provisionOsGroup,
  provisionOsSambaUser,
  reloadSmbdService,
  syncOsShareDirectory,
} from '../samba/osProvisioner.ts';
import { sanitizePrincipalList, validateShareName, writeSmbConf } from '../samba/smbConfParser.ts';

export const sambaUsersRouter = Router();

sambaUsersRouter.use(requireAuth);

const UNIX_NAME_RE = /^[a-z_][a-z0-9._-]{1,31}$/;

type SimpleShareLevel = 'none' | 'read' | 'write';

function setsEqual(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false;
  const setA = new Set(a);
  return b.every((item) => setA.has(item));
}

function trySyncSmbConf(actorUsername?: string): string | null {
  try {
    const next = stateStore.get();
    writeSmbConf(next.globalConfig, getEffectiveSmbShares(next));
    return null;
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Falha ao sincronizar smb.conf.';
    logEngine.record({
      source: 'smbd',
      level: 'warn',
      username: actorUsername,
      action: 'smbconf.sync_warning',
      message: `Conta salva no painel, mas não foi possível gravar smb.conf agora (${msg}).`,
    });
    return 'Conta salva com sucesso, porém o arquivo smb.conf não pôde ser sincronizado automaticamente (verifique permissões em /etc/samba).';
  }
}

function applyUserShareAccess(
  shares: ReturnType<typeof stateStore.get>['shares'],
  username: string,
  shareAccess: unknown
): boolean {
  if (!shareAccess || typeof shareAccess !== 'object') return false;
  const entries = Object.entries(shareAccess as Record<string, unknown>);
  if (entries.length === 0) return false;

  let changed = false;
  for (const [shareId, rawLevel] of entries) {
    if (rawLevel !== 'none' && rawLevel !== 'read' && rawLevel !== 'write') continue;
    const level: SimpleShareLevel = rawLevel;
    const share = shares.find((s) => s.id === shareId);
    if (!share) continue;

    const valid = new Set(share.validUsers);
    const write = new Set(share.writeList);
    const read = new Set(share.readList);
    const admin = new Set(share.adminUsers);

    valid.delete(username);
    write.delete(username);
    read.delete(username);
    admin.delete(username);

    if (level === 'read') {
      valid.add(username);
      read.add(username);
    } else if (level === 'write') {
      valid.add(username);
      write.add(username);
    }

    const nextValid = Array.from(valid);
    const nextWrite = Array.from(write);
    const nextRead = Array.from(read);
    const nextAdmin = Array.from(admin);

    const shareChanged =
      !setsEqual(share.validUsers, nextValid) ||
      !setsEqual(share.writeList, nextWrite) ||
      !setsEqual(share.readList, nextRead) ||
      !setsEqual(share.adminUsers, nextAdmin);

    if (shareChanged) {
      share.validUsers = nextValid;
      share.writeList = nextWrite;
      share.readList = nextRead;
      share.adminUsers = nextAdmin;
      share.updatedAt = new Date().toISOString();
      changed = true;
    }
  }

  return changed;
}

sambaUsersRouter.get('/', requirePermission('users:read'), (_req, res) => {
  const state = stateStore.get();
  const webAccessUsernames = state.panelUsers
    .filter((u) => u.active)
    .map((u) => u.username.toLowerCase());
  const twoFactorStatusByUsername: Record<
    string,
    { enabled: boolean; enabledAt: string | null; panelUserId: string; isAdminProfile: boolean }
  > = {};
  for (const pu of state.panelUsers) {
    twoFactorStatusByUsername[pu.username.toLowerCase()] = {
      enabled: Boolean(pu.twoFactorEnabled && pu.twoFactorSecret),
      enabledAt: pu.twoFactorEnabled && pu.twoFactorSecret ? pu.twoFactorEnabledAt ?? null : null,
      panelUserId: pu.id,
      isAdminProfile: pu.profileId !== 'profile-web-files',
    };
  }

  res.json({
    users: state.sambaUsers,
    groups: state.sambaGroups,
    shares: state.shares,
    webAccessUsernames,
    twoFactorStatusByUsername,
    requireAdminTwoFactor: Boolean(state.systemSettings.sessionPolicy?.requireAdminTwoFactor),
    shareRootPath: resolveConfinedPath(),
  });
});

sambaUsersRouter.post('/users', requirePermission('users:write'), async (req: AuthedRequest, res) => {
  const username = String(req.body?.username || '').trim().toLowerCase();
  const fullName = String(req.body?.fullName || '').trim();
  const primaryGroup = String(req.body?.primaryGroup || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const enableWebAccess = req.body?.enableWebAccess !== false;
  const requestedGroups: string[] = Array.isArray(req.body?.groups)
    ? req.body.groups.map((g: unknown) => String(g).trim().toLowerCase())
    : primaryGroup
      ? [primaryGroup]
      : [];

  if (!UNIX_NAME_RE.test(username)) {
    res.status(400).json({
      error: 'Nome de usuário Linux/Samba inválido (ex.: joao.silva).',
    });
    return;
  }
  if (!fullName) {
    res.status(400).json({ error: 'Informe o nome completo do usuário.' });
    return;
  }
  const pwdErr = validatePasswordStrength(password, username);
  if (pwdErr) {
    res.status(400).json({ error: `Senha: ${pwdErr}` });
    return;
  }

  let passwordMaxAgeDays = DEFAULT_PASSWORD_MAX_AGE_DAYS;
  try {
    passwordMaxAgeDays = sanitizePasswordMaxAgeDays(
      req.body?.passwordMaxAgeDays,
      DEFAULT_PASSWORD_MAX_AGE_DAYS
    );
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Vida útil de senha inválida.' });
    return;
  }

  const mustChangePassword = req.body?.mustChangePassword !== false;

  const state = stateStore.get();
  if (state.sambaUsers.some((u) => u.username === username)) {
    res.status(409).json({ error: `Usuário "${username}" já está cadastrado.` });
    return;
  }

  const validGroupNames = new Set(state.sambaGroups.map((g) => g.name));
  const groups = Array.from(
    new Set([primaryGroup, ...requestedGroups].filter((g) => g && validGroupNames.has(g)))
  );

  // Optional personal/dedicated Samba share created atomically alongside the user
  let newPersonalShare: SambaShare | null = null;
  const rawPersonalShare = req.body?.personalShare;
  if (rawPersonalShare && typeof rawPersonalShare === 'object' && rawPersonalShare.enabled === true) {
    if (!req.user?.effectivePermissions.includes('shares:write')) {
      res.status(403).json({
        error: 'Você não tem permissão para criar compartilhamentos Samba.',
      });
      return;
    }

    const shareName = String(rawPersonalShare.name || '').trim();
    const shareNameErr = validateShareName(shareName);
    if (shareNameErr) {
      res.status(400).json({ error: `Compartilhamento: ${shareNameErr}` });
      return;
    }
    if (state.shares.some((s) => s.name.toLowerCase() === shareName.toLowerCase())) {
      res.status(409).json({
        error: `O compartilhamento "[${shareName}]" já existe. Escolha outro nome para a pasta do usuário.`,
      });
      return;
    }

    let resolvedSharePath: string;
    try {
      const folderArg = String(rawPersonalShare.folderName || shareName).trim() || shareName;
      resolvedSharePath = resolveConfinedPath(folderArg);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Caminho da pasta do compartilhamento inválido.',
      });
      return;
    }

    const shareReadOnly = Boolean(rawPersonalShare.readOnly);
    const shareBrowseable = rawPersonalShare.browseable !== false;
    const includeSelectedGroups = Boolean(rawPersonalShare.includeSelectedGroups);
    const shareComment = String(rawPersonalShare.comment ?? `Pasta pessoal de ${fullName}`)
      .replace(/[\r\n]/g, ' ')
      .trim()
      .slice(0, 140);

    const sharePrincipals = sanitizePrincipalList([
      username,
      ...(includeSelectedGroups ? groups.map((g) => `@${g}`) : []),
    ]);

    newPersonalShare = {
      id: `share-${crypto.randomUUID().slice(0, 8)}`,
      name: shareName,
      path: resolvedSharePath,
      comment: shareComment,
      browseable: shareBrowseable,
      readOnly: shareReadOnly,
      guestOk: false,
      validUsers: sharePrincipals,
      writeList: shareReadOnly ? [] : sharePrincipals,
      readList: shareReadOnly ? sharePrincipals : [],
      adminUsers: [],
      createMask: '0660',
      directoryMask: '0770',
      forceGroup: includeSelectedGroups && groups[0] ? groups[0] : '',
      inheritAcls: true,
      vfsObjects: ['full_audit'],
      enabled: true,
      expiresAt: null,
      updatedAt: new Date().toISOString(),
    };

    try {
      if (!fs.existsSync(resolvedSharePath)) {
        fs.mkdirSync(resolvedSharePath, { recursive: true, mode: 0o775 });
      }
    } catch (err) {
      res.status(500).json({
        error:
          err instanceof Error
            ? `Não foi possível criar o diretório físico do compartilhamento: ${err.message}`
            : 'Não foi possível criar o diretório físico do compartilhamento.',
      });
      return;
    }
  }

  const nextUid = Math.max(1000, ...state.sambaUsers.map((u) => u.unixUid)) + 1;
  const now = new Date().toISOString();

  const created = {
    id: `smb-u-${crypto.randomUUID().slice(0, 8)}`,
    username,
    fullName,
    unixUid: nextUid,
    primaryGroup: groups[0] ?? 'sambashare',
    groups,
    enabled: true,
    homeDir: `/home/${username}`,
    createdAt: now,
    passwordLastSet: now,
    mustChangePassword,
    passwordMaxAgeDays,
  };

  let smbConfChanged = false;
  let webAccountLinked = false;

  stateStore.update((draft) => {
    draft.sambaUsers.push(created);
    for (const grp of draft.sambaGroups) {
      if (created.groups.includes(grp.name) && !grp.members.includes(username)) {
        grp.members.push(username);
      }
    }

    if (newPersonalShare) {
      draft.shares.push(newPersonalShare);
      smbConfChanged = true;
    }

    if (applyUserShareAccess(draft.shares, username, req.body?.shareAccess)) {
      smbConfChanged = true;
    }

    if (enableWebAccess) {
      const existingPanel = draft.panelUsers.find(
        (u) => u.username.toLowerCase() === username
      );
      if (!existingPanel) {
        draft.panelUsers.push({
          id: `usr-${crypto.randomUUID().slice(0, 8)}`,
          username,
          fullName,
          email: `${username}@sambaguard.local`,
          passwordHash: hashPassword(password),
          profileId: 'profile-web-files',
          groupIds: [],
          active: true,
          mustChangePassword,
          passwordMaxAgeDays,
          passwordLastChangedAt: now,
          createdAt: now,
          lastLoginAt: null,
        });
        webAccountLinked = true;
      } else if (existingPanel.profileId === 'profile-web-files') {
        existingPanel.fullName = fullName;
        existingPanel.passwordHash = hashPassword(password);
        existingPanel.active = true;
        existingPanel.mustChangePassword = mustChangePassword;
        existingPanel.passwordMaxAgeDays = passwordMaxAgeDays;
        existingPanel.passwordLastChangedAt = now;
        webAccountLinked = true;
      } else if (existingPanel.active) {
        webAccountLinked = true;
      }
    }
  });

  const warnings: string[] = [];
  const osUserRes = await provisionOsSambaUser({
    username: created.username,
    enabled: created.enabled,
    groups: created.groups.length > 0 ? created.groups : ['sambashare'],
    password,
    actor: req.user?.username,
  });
  if (osUserRes.warning) warnings.push(osUserRes.warning);

  const smbConfWarn = trySyncSmbConf(req.user?.username);
  if (smbConfWarn) warnings.push(smbConfWarn);

  if (smbConfChanged) {
    const updatedState = stateStore.get();
    for (const share of updatedState.shares) {
      if (
        share.id === newPersonalShare?.id ||
        share.validUsers.includes(username) ||
        share.writeList.includes(username) ||
        share.readList.includes(username)
      ) {
        const aclRes = await syncOsShareDirectory(share, req.user?.username);
        if (aclRes.warning) warnings.push(aclRes.warning);
      }
    }
  }

  const reloadRes = await reloadSmbdService(req.user?.username);
  if (reloadRes.warning) warnings.push(reloadRes.warning);
  const warning = warnings.length > 0 ? warnings.join(' ') : undefined;

  logEngine.record({
    source: 'audit',
    level: 'audit',
    username: req.user?.username,
    action: 'samba_user.created',
    message: `Usuário "${username}" (UID ${nextUid}) criado no Linux/Samba${webAccountLinked ? ' com acesso Web habilitado' : ''}${newPersonalShare ? ` e compartilhamento dedicado [${newPersonalShare.name}]` : ''} (validade senha: ${passwordMaxAgeDays > 0 ? `${passwordMaxAgeDays}d` : 'sem expiração'}, troca 1º acesso: ${mustChangePassword ? 'sim' : 'não'}).`,
  });

  if (newPersonalShare) {
    logEngine.record({
      source: 'smbd',
      level: 'audit',
      username: req.user?.username,
      share: newPersonalShare.name,
      action: 'share.created',
      message: `Compartilhamento [${newPersonalShare.name}] criado automaticamente no cadastro de "${username}" apontando para ${newPersonalShare.path}.`,
    });
  }

  res.status(201).json({
    user: created,
    webAccountLinked,
    loginUsername: username,
    createdShare: newPersonalShare,
    warning,
  });
});

sambaUsersRouter.put('/users/:id', requirePermission('users:write'), async (req: AuthedRequest, res) => {
  const { id } = req.params;
  const state = stateStore.get();
  const existing = state.sambaUsers.find((u) => u.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Usuário Samba não encontrado.' });
    return;
  }

  const fullName = String(req.body?.fullName ?? existing.fullName).trim();
  const enabled = typeof req.body?.enabled === 'boolean' ? req.body.enabled : existing.enabled;
  const newPassword = typeof req.body?.password === 'string' ? req.body.password : '';
  const enableWebAccess =
    typeof req.body?.enableWebAccess === 'boolean' ? req.body.enableWebAccess : undefined;
  const validGroupNames = new Set(state.sambaGroups.map((g) => g.name));
  const groups: string[] = Array.isArray(req.body?.groups)
    ? Array.from(
        new Set<string>(
          (req.body.groups as unknown[])
            .map((g) => String(g).trim().toLowerCase())
            .filter((g) => validGroupNames.has(g))
        )
      )
    : existing.groups;

  let passwordMaxAgeDays = existing.passwordMaxAgeDays ?? DEFAULT_PASSWORD_MAX_AGE_DAYS;
  try {
    passwordMaxAgeDays = sanitizePasswordMaxAgeDays(
      req.body?.passwordMaxAgeDays,
      passwordMaxAgeDays
    );
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Vida útil de senha inválida.' });
    return;
  }

  let mustChangePassword =
    typeof req.body?.mustChangePassword === 'boolean'
      ? req.body.mustChangePassword
      : Boolean(existing.mustChangePassword);

  if (newPassword.length > 0) {
    const pwdErr = validatePasswordStrength(newPassword, existing.username);
    if (pwdErr) {
      res.status(400).json({ error: `Senha: ${pwdErr}` });
      return;
    }
    if (typeof req.body?.mustChangePassword !== 'boolean') {
      mustChangePassword = true;
    }
  }

  // If enabling web access for the first time on an existing user without a panel account, require a password
  const targetLower = existing.username.toLowerCase();
  const existingPanelUser = state.panelUsers.find(
    (u) => u.username.toLowerCase() === targetLower
  );
  if (enableWebAccess === true && !existingPanelUser && newPassword.length === 0) {
    res.status(400).json({
      error: 'Informe uma senha forte para ativar o acesso Web desta conta pela primeira vez.',
    });
    return;
  }

  let smbConfChanged = false;
  let revokedPanelUserId: string | null = null;
  const now = new Date().toISOString();
  const callerCanManageRbac = Boolean(req.user?.effectivePermissions.includes('rbac:manage'));

  stateStore.update((draft) => {
    const target = draft.sambaUsers.find((u) => u.id === id);
    if (!target) return;
    target.fullName = fullName || target.fullName;
    target.enabled = enabled;
    target.groups = groups;
    target.passwordMaxAgeDays = passwordMaxAgeDays;
    target.mustChangePassword = mustChangePassword;
    if (groups.length > 0 && !groups.includes(target.primaryGroup)) {
      target.primaryGroup = groups[0];
    }
    if (newPassword.length > 0) {
      target.passwordLastSet = now;
    }

    for (const grp of draft.sambaGroups) {
      const shouldBeMember = groups.includes(grp.name);
      const isMember = grp.members.includes(target.username);
      if (shouldBeMember && !isMember) grp.members.push(target.username);
      if (!shouldBeMember && isMember) {
        grp.members = grp.members.filter((m) => m !== target.username);
      }
    }

    if (applyUserShareAccess(draft.shares, target.username, req.body?.shareAccess)) {
      smbConfChanged = true;
    }

    // Sync linked Web Files portal user (never downgrade non-web-files admin/operator accounts)
    const linkedPanel = draft.panelUsers.find(
      (u) => u.username.toLowerCase() === target.username.toLowerCase()
    );
    if (linkedPanel && linkedPanel.profileId === 'profile-web-files') {
      linkedPanel.fullName = target.fullName;
      linkedPanel.passwordMaxAgeDays = passwordMaxAgeDays;
      linkedPanel.mustChangePassword = mustChangePassword;
      if (enableWebAccess !== undefined) {
        linkedPanel.active = enabled && enableWebAccess;
      } else {
        linkedPanel.active = enabled && linkedPanel.active;
      }
      if (newPassword.length > 0) {
        linkedPanel.passwordHash = hashPassword(newPassword);
        linkedPanel.passwordLastChangedAt = now;
        revokedPanelUserId = linkedPanel.id;
      }
      if (!linkedPanel.active) {
        revokedPanelUserId = linkedPanel.id;
      }
    } else if (
      linkedPanel &&
      callerCanManageRbac &&
      linkedPanel.profileId !== 'profile-super-admin' &&
      newPassword.length > 0
    ) {
      // Allow RBAC administrators to sync a reset password for operator/auditor accounts too
      linkedPanel.passwordHash = hashPassword(newPassword);
      linkedPanel.passwordLastChangedAt = now;
      linkedPanel.mustChangePassword = mustChangePassword;
      linkedPanel.passwordMaxAgeDays = passwordMaxAgeDays;
      revokedPanelUserId = linkedPanel.id;
    } else if (!linkedPanel && enableWebAccess === true && newPassword.length > 0) {
      draft.panelUsers.push({
        id: `usr-${crypto.randomUUID().slice(0, 8)}`,
        username: target.username.toLowerCase(),
        fullName: target.fullName,
        email: `${target.username.toLowerCase()}@sambaguard.local`,
        passwordHash: hashPassword(newPassword),
        profileId: 'profile-web-files',
        groupIds: [],
        active: enabled,
        mustChangePassword,
        passwordMaxAgeDays,
        passwordLastChangedAt: now,
        createdAt: now,
        lastLoginAt: null,
      });
    }
  });

  if (revokedPanelUserId) {
    clearTwoFactorTransientStateForUser(revokedPanelUserId);
    revokeSessionsForUser(revokedPanelUserId);
  }

  const warnings: string[] = [];
  const osUserRes = await provisionOsSambaUser({
    username: existing.username,
    enabled,
    groups: groups.length > 0 ? groups : ['sambashare'],
    password: newPassword.length > 0 ? newPassword : undefined,
    actor: req.user?.username,
  });
  if (osUserRes.warning) warnings.push(osUserRes.warning);

  if (smbConfChanged) {
    const smbConfWarn = trySyncSmbConf(req.user?.username);
    if (smbConfWarn) warnings.push(smbConfWarn);

    const updatedState = stateStore.get();
    for (const share of updatedState.shares) {
      if (
        share.validUsers.includes(existing.username) ||
        share.writeList.includes(existing.username) ||
        share.readList.includes(existing.username)
      ) {
        const aclRes = await syncOsShareDirectory(share, req.user?.username);
        if (aclRes.warning) warnings.push(aclRes.warning);
      }
    }
  }

  const reloadRes = await reloadSmbdService(req.user?.username);
  if (reloadRes.warning) warnings.push(reloadRes.warning);
  const warning = warnings.length > 0 ? warnings.join(' ') : undefined;

  logEngine.record({
    source: 'audit',
    level: 'audit',
    username: req.user?.username,
    action: 'samba_user.updated',
    message: `Conta "${existing.username}" atualizada no Linux/Samba (validade senha: ${passwordMaxAgeDays > 0 ? `${passwordMaxAgeDays}d` : 'sem expiração'}, troca obrigatória: ${mustChangePassword ? 'sim' : 'não'}).`,
  });

  const refreshed = stateStore.get();
  const webAccountLinked = refreshed.panelUsers.some(
    (u) => u.username.toLowerCase() === existing.username.toLowerCase() && u.active
  );

  res.json({
    user: refreshed.sambaUsers.find((u) => u.id === id),
    webAccountLinked,
    warning,
  });
});

sambaUsersRouter.delete('/users/:id', requirePermission('users:write'), async (req: AuthedRequest, res) => {
  const { id } = req.params;
  const state = stateStore.get();
  const existing = state.sambaUsers.find((u) => u.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Usuário Samba não encontrado.' });
    return;
  }

  let removedWebUserId: string | null = null;
  const affectedDelegatedFileIds: string[] = [];
  const closeDelegatedShareNames: string[] = [];
  stateStore.update((draft) => {
    draft.sambaUsers = draft.sambaUsers.filter((u) => u.id !== id);
    for (const grp of draft.sambaGroups) {
      grp.members = grp.members.filter((m) => m !== existing.username);
    }
    for (const share of draft.shares) {
      share.validUsers = share.validUsers.filter((u) => u !== existing.username);
      share.writeList = share.writeList.filter((u) => u !== existing.username);
      share.readList = share.readList.filter((u) => u !== existing.username);
      share.adminUsers = share.adminUsers.filter((u) => u !== existing.username);
    }
    for (const grant of draft.delegatedShares ?? []) {
      if (
        grant.active &&
        (grant.ownerUsername === existing.username || grant.targetUsername === existing.username)
      ) {
        grant.active = false;
        closeDelegatedShareNames.push(grant.sambaShareName);
        if (grant.itemType === 'file') {
          affectedDelegatedFileIds.push(grant.id);
        }
      }
    }
    const linkedWebUser = draft.panelUsers.find(
      (u) =>
        u.username.toLowerCase() === existing.username.toLowerCase() &&
        u.profileId === 'profile-web-files'
    );
    if (linkedWebUser) {
      removedWebUserId = linkedWebUser.id;
      draft.panelUsers = draft.panelUsers.filter((u) => u.id !== linkedWebUser.id);
    }
  });

  for (const grantId of affectedDelegatedFileIds) {
    cleanupDelegatedFileStaging(grantId);
  }

  if (removedWebUserId) {
    clearTwoFactorTransientStateForUser(removedWebUserId);
    revokeSessionsForUser(removedWebUserId);
  }

  const warnings: string[] = [];
  const delRes = await deleteOsSambaUser(existing.username, req.user?.username);
  if (delRes.warning) warnings.push(delRes.warning);

  const smbConfWarn = trySyncSmbConf(req.user?.username);
  if (smbConfWarn) warnings.push(smbConfWarn);

  const reloadRes = await reloadSmbdService(
    req.user?.username,
    closeDelegatedShareNames.length > 0 ? closeDelegatedShareNames : undefined
  );
  if (reloadRes.warning) warnings.push(reloadRes.warning);

  logEngine.record({
    source: 'audit',
    level: 'warn',
    username: req.user?.username,
    action: 'samba_user.deleted',
    message: `Conta Samba "${existing.username}" removida da base pdbedit e das ACLs de compartilhamento.`,
  });

  res.json({ ok: true, warning: warnings.length > 0 ? warnings.join(' ') : undefined });
});

sambaUsersRouter.post('/users/:id/reset-2fa', requirePermission('users:write'), (req: AuthedRequest, res) => {
  const { id } = req.params;
  const state = stateStore.get();
  const existing = state.sambaUsers.find((u) => u.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Usuário Samba não encontrado.' });
    return;
  }

  const linkedPanel = state.panelUsers.find(
    (u) => u.username.toLowerCase() === existing.username.toLowerCase()
  );
  if (!linkedPanel) {
    res.status(404).json({ error: 'Este usuário não possui conta de acesso Web vinculada.' });
    return;
  }

  const callerCanManageRbac = Boolean(req.user?.effectivePermissions.includes('rbac:manage'));
  if (linkedPanel.profileId !== 'profile-web-files' && !callerCanManageRbac) {
    res.status(403).json({
      error: 'Apenas administradores com permissão RBAC podem resetar o 2FA de contas administrativas.',
    });
    return;
  }

  if (!linkedPanel.twoFactorEnabled && !linkedPanel.twoFactorSecret) {
    res.status(400).json({ error: 'Este usuário não possui autenticação em dois fatores ativa.' });
    return;
  }

  stateStore.update((draft) => {
    const target = draft.panelUsers.find((u) => u.id === linkedPanel.id);
    if (!target) return;
    target.twoFactorEnabled = false;
    target.twoFactorSecret = null;
    target.twoFactorEnabledAt = null;
    target.twoFactorRecoveryCodeHashes = [];
    target.twoFactorLastUsedStep = null;
    target.twoFactorPromptSnoozedUntil = null;
  });

  clearTwoFactorTransientStateForUser(linkedPanel.id);
  revokeSessionsForUser(linkedPanel.id);

  logEngine.record({
    source: 'panel',
    level: 'audit',
    username: req.user?.username,
    clientIp: req.ip,
    action: 'samba_user.2fa_reset',
    message: `2FA da conta "${linkedPanel.username}" resetado por "${req.user?.username}". Todas as sessões anteriores foram invalidadas.`,
  });

  res.json({ ok: true, selfReset: req.user?.id === linkedPanel.id });
});

sambaUsersRouter.post('/groups', requirePermission('users:write'), async (req: AuthedRequest, res) => {
  const name = String(req.body?.name || '').trim().toLowerCase();
  const description = String(req.body?.description || '').trim();

  if (!UNIX_NAME_RE.test(name)) {
    res.status(400).json({ error: 'Nome de grupo POSIX inválido (ex.: diretoria, vendas).' });
    return;
  }

  const state = stateStore.get();
  if (state.sambaGroups.some((g) => g.name === name)) {
    res.status(409).json({ error: `Grupo POSIX "${name}" já existe.` });
    return;
  }

  const nextGid = Math.max(2000, ...state.sambaGroups.map((g) => g.gid)) + 1;
  const created = {
    id: `smb-g-${crypto.randomUUID().slice(0, 8)}`,
    name,
    gid: nextGid,
    description: description || `Grupo de acesso Samba @${name}`,
    members: [] as string[],
  };

  stateStore.update((draft) => {
    draft.sambaGroups.push(created);
  });

  const grpRes = await provisionOsGroup(name, req.user?.username);

  logEngine.record({
    source: 'audit',
    level: 'audit',
    username: req.user?.username,
    action: 'samba_group.created',
    message: `Grupo Linux/Samba "@${name}" (GID ${nextGid}) criado.`,
  });

  res.status(201).json({ group: created, warning: grpRes.warning });
});

/**
 * Updates SMB share access matrix for a specific share (validUsers, writeList, readList, adminUsers).
 */
sambaUsersRouter.put(
  '/matrix/:shareId',
  requirePermission('permissions:manage'),
  async (req: AuthedRequest, res) => {
    const { shareId } = req.params;
    const state = stateStore.get();
    const existing = state.shares.find((s) => s.id === shareId);
    if (!existing) {
      res.status(404).json({ error: 'Compartilhamento não encontrado.' });
      return;
    }

    const validUsers = sanitizePrincipalList(req.body?.validUsers);
    const writeList = sanitizePrincipalList(req.body?.writeList);
    const readList = sanitizePrincipalList(req.body?.readList);
    const adminUsers = sanitizePrincipalList(req.body?.adminUsers);

    stateStore.update((draft) => {
      const target = draft.shares.find((s) => s.id === shareId);
      if (!target) return;
      target.validUsers = validUsers;
      target.writeList = writeList;
      target.readList = readList;
      target.adminUsers = adminUsers;
      target.updatedAt = new Date().toISOString();
    });

    const warnings: string[] = [];
    const smbConfWarn = trySyncSmbConf(req.user?.username);
    if (smbConfWarn) warnings.push(smbConfWarn);

    const next = stateStore.get();
    const updatedShare = next.shares.find((s) => s.id === shareId);
    if (updatedShare) {
      const aclRes = await syncOsShareDirectory(updatedShare, req.user?.username);
      if (aclRes.warning) warnings.push(aclRes.warning);
    }

    const reloadRes = await reloadSmbdService(req.user?.username);
    if (reloadRes.warning) warnings.push(reloadRes.warning);

    logEngine.record({
      source: 'audit',
      level: 'audit',
      username: req.user?.username,
      share: existing.name,
      action: 'permissions.matrix_updated',
      message: `Matriz de acesso de [${existing.name}] atualizada (${validUsers.length} válidos, ${writeList.length} escrita, ${adminUsers.length} admin).`,
    });

    res.json({
      share: updatedShare,
      warning: warnings.length > 0 ? warnings.join(' ') : undefined,
    });
  }
);
