import crypto from 'node:crypto';
import { Router } from 'express';
import { type AuthedRequest, requireAuth, requirePermission } from '../auth/session.ts';
import {
  DEFAULT_PASSWORD_MAX_AGE_DAYS,
  sanitizePasswordMaxAgeDays,
  validatePasswordStrength,
} from '../auth/password.ts';
import { stateStore } from '../db/store.ts';
import { logEngine } from '../samba/logWatcher.ts';
import { sanitizePrincipalList, writeSmbConf } from '../samba/smbConfParser.ts';

export const sambaUsersRouter = Router();

sambaUsersRouter.use(requireAuth);

const UNIX_NAME_RE = /^[a-z_][a-z0-9._-]{1,31}$/;

sambaUsersRouter.get('/', requirePermission('users:read'), (_req, res) => {
  const state = stateStore.get();
  res.json({
    users: state.sambaUsers,
    groups: state.sambaGroups,
    shares: state.shares,
  });
});

sambaUsersRouter.post('/users', requirePermission('users:write'), (req: AuthedRequest, res) => {
  const username = String(req.body?.username || '').trim().toLowerCase();
  const fullName = String(req.body?.fullName || '').trim();
  const primaryGroup = String(req.body?.primaryGroup || 'colaboradores').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const requestedGroups: string[] = Array.isArray(req.body?.groups)
    ? req.body.groups.map((g: unknown) => String(g).trim().toLowerCase())
    : [primaryGroup];

  if (!UNIX_NAME_RE.test(username)) {
    res.status(400).json({
      error: 'Nome de usuário Linux/Samba inválido (ex.: joao.silva).',
    });
    return;
  }
  if (!fullName) {
    res.status(400).json({ error: 'Informe o nome completo do usuário Samba.' });
    return;
  }
  const pwdErr = validatePasswordStrength(password, username);
  if (pwdErr) {
    res.status(400).json({ error: `Senha SMB: ${pwdErr}` });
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
    res.status(409).json({ error: `Usuário Samba "${username}" já está cadastrado.` });
    return;
  }

  const validGroupNames = new Set(state.sambaGroups.map((g) => g.name));
  const groups = Array.from(
    new Set([primaryGroup, ...requestedGroups].filter((g) => validGroupNames.has(g)))
  );
  const nextUid = Math.max(1000, ...state.sambaUsers.map((u) => u.unixUid)) + 1;
  const now = new Date().toISOString();

  const created = {
    id: `smb-u-${crypto.randomUUID().slice(0, 8)}`,
    username,
    fullName,
    unixUid: nextUid,
    primaryGroup: groups[0] ?? 'colaboradores',
    groups: groups.length > 0 ? groups : ['colaboradores'],
    enabled: true,
    homeDir: `/home/${username}`,
    createdAt: now,
    passwordLastSet: now,
    mustChangePassword,
    passwordMaxAgeDays,
  };

  stateStore.update((draft) => {
    draft.sambaUsers.push(created);
    for (const grp of draft.sambaGroups) {
      if (created.groups.includes(grp.name) && !grp.members.includes(username)) {
        grp.members.push(username);
      }
    }
  });

  logEngine.record({
    source: 'audit',
    level: 'audit',
    username: req.user?.username,
    action: 'samba_user.created',
    message: `Conta Samba "${username}" (UID ${nextUid}) provisionada (validade senha: ${passwordMaxAgeDays > 0 ? `${passwordMaxAgeDays}d` : 'sem expiração'}, troca 1º acesso: ${mustChangePassword ? 'sim' : 'não'}).`,
  });

  res.status(201).json({ user: created });
});

sambaUsersRouter.put('/users/:id', requirePermission('users:write'), (req: AuthedRequest, res) => {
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
      res.status(400).json({ error: `Senha SMB: ${pwdErr}` });
      return;
    }
    if (typeof req.body?.mustChangePassword !== 'boolean') {
      mustChangePassword = true;
    }
  }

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
      target.passwordLastSet = new Date().toISOString();
    }

    for (const grp of draft.sambaGroups) {
      const shouldBeMember = groups.includes(grp.name);
      const isMember = grp.members.includes(target.username);
      if (shouldBeMember && !isMember) grp.members.push(target.username);
      if (!shouldBeMember && isMember) {
        grp.members = grp.members.filter((m) => m !== target.username);
      }
    }
  });

  logEngine.record({
    source: 'audit',
    level: 'audit',
    username: req.user?.username,
    action: 'samba_user.updated',
    message: `Conta Samba "${existing.username}" atualizada (validade senha: ${passwordMaxAgeDays > 0 ? `${passwordMaxAgeDays}d` : 'sem expiração'}, troca obrigatória: ${mustChangePassword ? 'sim' : 'não'}).`,
  });

  res.json({ user: stateStore.get().sambaUsers.find((u) => u.id === id) });
});

sambaUsersRouter.delete('/users/:id', requirePermission('users:write'), (req: AuthedRequest, res) => {
  const { id } = req.params;
  const state = stateStore.get();
  const existing = state.sambaUsers.find((u) => u.id === id);
  if (!existing) {
    res.status(404).json({ error: 'Usuário Samba não encontrado.' });
    return;
  }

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
  });

  const next = stateStore.get();
  writeSmbConf(next.globalConfig, next.shares);

  logEngine.record({
    source: 'audit',
    level: 'warn',
    username: req.user?.username,
    action: 'samba_user.deleted',
    message: `Conta Samba "${existing.username}" removida da base pdbedit e das ACLs de compartilhamento.`,
  });

  res.json({ ok: true });
});

sambaUsersRouter.post('/groups', requirePermission('users:write'), (req: AuthedRequest, res) => {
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

  logEngine.record({
    source: 'audit',
    level: 'audit',
    username: req.user?.username,
    action: 'samba_group.created',
    message: `Grupo Linux/Samba "@${name}" (GID ${nextGid}) criado.`,
  });

  res.status(201).json({ group: created });
});

/**
 * Updates SMB share access matrix for a specific share (validUsers, writeList, readList, adminUsers).
 */
sambaUsersRouter.put(
  '/matrix/:shareId',
  requirePermission('permissions:manage'),
  (req: AuthedRequest, res) => {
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

    const next = stateStore.get();
    writeSmbConf(next.globalConfig, next.shares);

    logEngine.record({
      source: 'audit',
      level: 'audit',
      username: req.user?.username,
      share: existing.name,
      action: 'permissions.matrix_updated',
      message: `Matriz de acesso de [${existing.name}] atualizada (${validUsers.length} válidos, ${writeList.length} escrita, ${adminUsers.length} admin).`,
    });

    res.json({ share: next.shares.find((s) => s.id === shareId) });
  }
);
