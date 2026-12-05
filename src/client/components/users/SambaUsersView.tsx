import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Plus,
  Trash2,
  UserPlus,
  Users,
  X,
} from 'lucide-react';
import type { SambaGroup, SambaShare, SambaUserAccount } from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import { apiRequest } from '../../services/api';
import {
  isStrongPassword,
  PasswordStrengthChecklist,
} from '../auth/PasswordStrengthChecklist';

type AccessLevel = 'none' | 'read' | 'write' | 'admin';

const PASSWORD_AGE_PRESETS = [
  { label: '15d', days: 15 },
  { label: '30d (padrão)', days: 30 },
  { label: '60d', days: 60 },
  { label: '90d', days: 90 },
  { label: '180d', days: 180 },
  { label: 'Sem expiração', days: 0 },
];

function computeSambaPasswordStatus(u: SambaUserAccount): {
  ageLabel: string;
  stateLabel: string;
  toneClass: string;
} {
  const maxDays = u.passwordMaxAgeDays ?? 30;
  const ageLabel = maxDays === 0 ? 'Sem expiração' : `${maxDays}d`;

  if (u.mustChangePassword) {
    return {
      ageLabel,
      stateLabel: 'Troca 1º acesso',
      toneClass: 'text-amber-700 dark:text-amber-400 font-medium',
    };
  }

  if (maxDays === 0) {
    return {
      ageLabel,
      stateLabel: 'Válida',
      toneClass: 'text-slate-500 dark:text-slate-400',
    };
  }

  const lastMs = Date.parse(u.passwordLastSet);
  if (Number.isNaN(lastMs)) {
    return {
      ageLabel,
      stateLabel: 'Válida',
      toneClass: 'text-slate-500 dark:text-slate-400',
    };
  }

  const expiresMs = lastMs + maxDays * 24 * 60 * 60 * 1000;
  const remaining = Math.ceil((expiresMs - Date.now()) / (24 * 60 * 60 * 1000));
  if (remaining <= 0) {
    return {
      ageLabel,
      stateLabel: 'Expirada',
      toneClass: 'text-red-700 dark:text-red-400 font-medium',
    };
  }

  return {
    ageLabel,
    stateLabel: `Expira em ${remaining}d`,
    toneClass:
      remaining <= 5
        ? 'text-amber-700 dark:text-amber-400 font-medium'
        : 'text-slate-500 dark:text-slate-400',
  };
}

function resolvePrincipalLevel(share: SambaShare, principal: string): AccessLevel {
  if (share.adminUsers.includes(principal)) return 'admin';
  if (share.writeList.includes(principal)) return 'write';
  if (share.readList.includes(principal) || share.validUsers.includes(principal)) return 'read';
  return 'none';
}

export function SambaUsersView() {
  const { token, hasPermission } = useAuth();
  const [tab, setTab] = useState<'users' | 'groups' | 'matrix'>('users');
  const [users, setUsers] = useState<SambaUserAccount[]>([]);
  const [groups, setGroups] = useState<SambaGroup[]>([]);
  const [shares, setShares] = useState<SambaShare[]>([]);
  const [selectedShareId, setSelectedShareId] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  // Create user modal
  const [userModalOpen, setUserModalOpen] = useState(false);
  const [editingUser, setEditingUser] = useState<SambaUserAccount | null>(null);
  const [uUsername, setUUsername] = useState('');
  const [uFullName, setUFullName] = useState('');
  const [uPassword, setUPassword] = useState('');
  const [uGroups, setUGroups] = useState<string[]>(['colaboradores']);
  const [uEnabled, setUEnabled] = useState(true);
  const [uPasswordMaxAgeDays, setUPasswordMaxAgeDays] = useState(30);
  const [uMustChangePassword, setUMustChangePassword] = useState(true);

  // Create group modal
  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [gName, setGName] = useState('');
  const [gDescription, setGDescription] = useState('');

  const canWriteUsers = hasPermission('users:write');
  const canManageMatrix = hasPermission('permissions:manage');

  const loadAll = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    try {
      const res = await apiRequest<{
        users: SambaUserAccount[];
        groups: SambaGroup[];
        shares: SambaShare[];
      }>('/api/samba', { token });
      setUsers(res.users);
      setGroups(res.groups);
      setShares(res.shares);
      setSelectedShareId((prev) => prev || res.shares[0]?.id || '');
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao carregar contas Samba.',
      });
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const openCreateUser = () => {
    setEditingUser(null);
    setUUsername('');
    setUFullName('');
    setUPassword('');
    setUGroups([groups[0]?.name || 'colaboradores']);
    setUEnabled(true);
    setUPasswordMaxAgeDays(30);
    setUMustChangePassword(true);
    setUserModalOpen(true);
  };

  const openEditUser = (u: SambaUserAccount) => {
    setEditingUser(u);
    setUUsername(u.username);
    setUFullName(u.fullName);
    setUPassword('');
    setUGroups(u.groups);
    setUEnabled(u.enabled);
    setUPasswordMaxAgeDays(u.passwordMaxAgeDays ?? 30);
    setUMustChangePassword(u.mustChangePassword ?? false);
    setUserModalOpen(true);
  };

  const handleSaveUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token) return;
    const targetUsername = editingUser ? editingUser.username : uUsername;
    if ((!editingUser || uPassword.length > 0) && !isStrongPassword(uPassword, targetUsername)) {
      setNotice({
        kind: 'err',
        text: 'A senha SMB precisa cumprir todos os requisitos de senha forte (mínimo 8 caracteres, maiúscula, minúscula, número e símbolo).',
      });
      return;
    }

    setSaving(true);
    setNotice(null);
    try {
      if (editingUser) {
        await apiRequest(`/api/samba/users/${editingUser.id}`, {
          method: 'PUT',
          token,
          body: {
            fullName: uFullName,
            groups: uGroups,
            enabled: uEnabled,
            password: uPassword || undefined,
            passwordMaxAgeDays: uPasswordMaxAgeDays,
            mustChangePassword: uMustChangePassword,
          },
        });
        setNotice({ kind: 'ok', text: `Conta Samba "${editingUser.username}" atualizada.` });
      } else {
        await apiRequest('/api/samba/users', {
          method: 'POST',
          token,
          body: {
            username: uUsername,
            fullName: uFullName,
            password: uPassword,
            primaryGroup: uGroups[0] || 'colaboradores',
            groups: uGroups,
            passwordMaxAgeDays: uPasswordMaxAgeDays,
            mustChangePassword: uMustChangePassword,
          },
        });
        setNotice({
          kind: 'ok',
          text: `Conta Samba "${uUsername}" criada (${
            uPasswordMaxAgeDays === 0 ? 'sem expiração' : `vida útil de ${uPasswordMaxAgeDays} dias`
          }).`,
        });
      }
      setUserModalOpen(false);
      await loadAll();
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao salvar usuário Samba.',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteUser = async (u: SambaUserAccount) => {
    if (!token) return;
    setNotice(null);
    try {
      await apiRequest(`/api/samba/users/${u.id}`, { method: 'DELETE', token });
      setNotice({ kind: 'ok', text: `Usuário Samba "${u.username}" removido.` });
      await loadAll();
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao excluir usuário.',
      });
    }
  };

  const handleCreateGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token) return;
    setSaving(true);
    setNotice(null);
    try {
      await apiRequest('/api/samba/groups', {
        method: 'POST',
        token,
        body: { name: gName, description: gDescription },
      });
      setGroupModalOpen(false);
      setGName('');
      setGDescription('');
      setNotice({ kind: 'ok', text: `Grupo POSIX "@${gName}" criado.` });
      await loadAll();
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao criar grupo.',
      });
    } finally {
      setSaving(false);
    }
  };

  const selectedShare = shares.find((s) => s.id === selectedShareId) || null;

  const handleUpdateMatrix = async (principal: string, level: AccessLevel) => {
    if (!token || !selectedShare) return;
    setSaving(true);
    setNotice(null);

    const validUsers = new Set(selectedShare.validUsers);
    const writeList = new Set(selectedShare.writeList);
    const readList = new Set(selectedShare.readList);
    const adminUsers = new Set(selectedShare.adminUsers);

    validUsers.delete(principal);
    writeList.delete(principal);
    readList.delete(principal);
    adminUsers.delete(principal);

    if (level === 'read') {
      validUsers.add(principal);
      readList.add(principal);
    } else if (level === 'write') {
      validUsers.add(principal);
      writeList.add(principal);
    } else if (level === 'admin') {
      validUsers.add(principal);
      writeList.add(principal);
      adminUsers.add(principal);
    }

    try {
      const res = await apiRequest<{ share: SambaShare }>(
        `/api/samba/matrix/${selectedShare.id}`,
        {
          method: 'PUT',
          token,
          body: {
            validUsers: Array.from(validUsers),
            writeList: Array.from(writeList),
            readList: Array.from(readList),
            adminUsers: Array.from(adminUsers),
          },
        }
      );
      setShares((prev) => prev.map((s) => (s.id === res.share.id ? res.share : s)));
      setNotice({
        kind: 'ok',
        text: `Permissão de "${principal}" em [${selectedShare.name}] atualizada em smb.conf.`,
      });
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao atualizar matriz de acesso.',
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      {notice && (
        <div
          className={`flex items-center justify-between gap-4 rounded-lg border px-4 py-3 text-sm ${
            notice.kind === 'ok'
              ? 'border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300'
              : 'border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 text-red-700 dark:text-red-300'
          }`}
        >
          <div className="flex items-center gap-2">
            {notice.kind === 'ok' ? (
              <CheckCircle2 className="h-4 w-4 shrink-0" />
            ) : (
              <AlertTriangle className="h-4 w-4 shrink-0" />
            )}
            <span>{notice.text}</span>
          </div>
          <button type="button" onClick={() => setNotice(null)} className="text-xs underline">
            Fechar
          </button>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="inline-flex items-center gap-1 rounded-lg bg-slate-200/70 dark:bg-slate-800/80 p-1">
          {[
            { id: 'users' as const, label: `Usuários Samba (${users.length})` },
            { id: 'groups' as const, label: `Grupos POSIX (${groups.length})` },
            { id: 'matrix' as const, label: 'Matriz de Permissões SMB' },
          ].map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                tab === item.id
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2">
          {canWriteUsers && tab === 'groups' && (
            <button
              type="button"
              onClick={() => setGroupModalOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-3.5 py-2 text-xs font-medium text-white whitespace-nowrap"
            >
              <Users className="h-3.5 w-3.5" />
              Novo grupo POSIX
            </button>
          )}
          {canWriteUsers && tab !== 'groups' && (
            <button
              type="button"
              onClick={openCreateUser}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-3.5 py-2 text-xs font-medium text-white whitespace-nowrap"
            >
              <UserPlus className="h-3.5 w-3.5" />
              Novo usuário Samba
            </button>
          )}
        </div>
      </div>

      {tab === 'users' && (
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="px-5 py-3">Usuário</th>
                <th className="px-4 py-3 text-right">UID</th>
                <th className="px-4 py-3">Grupos POSIX</th>
                <th className="px-4 py-3">Política de Senha</th>
                <th className="px-4 py-3">Status SMB</th>
                <th className="px-5 py-3 text-right">Ações</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {loading ? (
                <tr>
                  <td colSpan={6} className="px-5 py-8 text-center text-slate-500">
                    Carregando base pdbedit...
                  </td>
                </tr>
              ) : (
                users.map((u) => {
                  const pwdStatus = computeSambaPasswordStatus(u);
                  return (
                    <tr key={u.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                      <td className="px-5 py-3.5">
                        <div className="font-mono text-xs font-semibold text-slate-900 dark:text-white">
                          {u.username}
                        </div>
                        <div className="text-xs text-slate-500 dark:text-slate-400">{u.fullName}</div>
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono text-xs text-slate-600 dark:text-slate-400 tabular-nums">
                        {u.unixUid}
                      </td>
                      <td className="px-4 py-3.5 font-mono text-xs text-slate-700 dark:text-slate-300">
                        {u.groups.map((g) => `@${g}`).join(' · ')}
                      </td>
                      <td className="px-4 py-3.5 text-xs whitespace-nowrap tabular-nums">
                        <span className="font-mono text-slate-700 dark:text-slate-300">
                          {pwdStatus.ageLabel}
                        </span>
                        <span className="mx-1.5 text-slate-300 dark:text-slate-700" aria-hidden="true">
                          ·
                        </span>
                        <span className={pwdStatus.toneClass}>{pwdStatus.stateLabel}</span>
                      </td>
                      <td className="px-4 py-3.5 text-xs font-medium whitespace-nowrap">
                        <span
                          className={
                            u.enabled
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : 'text-amber-700 dark:text-amber-400'
                          }
                        >
                          {u.enabled ? 'Habilitado' : 'Bloqueado'}
                        </span>
                      </td>
                      <td className="px-5 py-3.5 text-right whitespace-nowrap">
                        {canWriteUsers ? (
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() => openEditUser(u)}
                              className="rounded border border-slate-200 dark:border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                            >
                              Editar / Senha
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleDeleteUser(u)}
                              className="inline-flex items-center gap-1 rounded border border-red-200 dark:border-red-900/70 px-2.5 py-1 text-xs font-medium text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40"
                            >
                              <Trash2 className="h-3 w-3" />
                              Excluir
                            </button>
                          </div>
                        ) : (
                          <span className="text-xs text-slate-400">Somente leitura</span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </section>
      )}

      {tab === 'groups' && (
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="px-5 py-3">Grupo</th>
                <th className="px-4 py-3 text-right">GID</th>
                <th className="px-4 py-3">Descrição</th>
                <th className="px-5 py-3">Membros</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {groups.map((g) => (
                <tr key={g.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                  <td className="px-5 py-3.5 font-mono text-xs font-semibold text-slate-900 dark:text-white">
                    @{g.name}
                  </td>
                  <td className="px-4 py-3.5 text-right font-mono text-xs text-slate-600 dark:text-slate-400 tabular-nums">
                    {g.gid}
                  </td>
                  <td className="px-4 py-3.5 text-xs text-slate-600 dark:text-slate-400">
                    {g.description}
                  </td>
                  <td className="px-5 py-3.5 font-mono text-xs text-slate-700 dark:text-slate-300">
                    {g.members.length > 0 ? g.members.join(', ') : 'Sem membros'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {tab === 'matrix' && (
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Matriz de acesso por compartilhamento
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Define valid users, read list, write list e admin users diretamente no smb.conf
              </p>
            </div>
            <div className="flex items-center gap-2">
              <label
                htmlFor="matrix-share-select"
                className="text-xs font-medium text-slate-600 dark:text-slate-400"
              >
                Compartilhamento:
              </label>
              <select
                id="matrix-share-select"
                value={selectedShareId}
                onChange={(e) => setSelectedShareId(e.target.value)}
                className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-mono"
              >
                {shares.map((s) => (
                  <option key={s.id} value={s.id}>
                    [{s.name}] — {s.path}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {selectedShare && (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="px-5 py-3">Entidade Samba</th>
                    <th className="px-4 py-3">Tipo</th>
                    <th className="px-5 py-3 text-right">Nível de Acesso em [{selectedShare.name}]</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                  {[
                    ...groups.map((g) => ({
                      principal: `@${g.name}`,
                      label: g.description,
                      kind: 'Grupo POSIX',
                    })),
                    ...users.map((u) => ({
                      principal: u.username,
                      label: u.fullName,
                      kind: 'Usuário Samba',
                    })),
                  ].map((row) => {
                    const current = resolvePrincipalLevel(selectedShare, row.principal);
                    return (
                      <tr
                        key={row.principal}
                        className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40"
                      >
                        <td className="px-5 py-3">
                          <div className="font-mono text-xs font-semibold text-slate-900 dark:text-white">
                            {row.principal}
                          </div>
                          <div className="text-xs text-slate-500 dark:text-slate-400">{row.label}</div>
                        </td>
                        <td className="px-4 py-3 text-xs text-slate-600 dark:text-slate-400">
                          {row.kind}
                        </td>
                        <td className="px-5 py-3 text-right">
                          <div className="inline-flex items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-800 p-1">
                            {(
                              [
                                ['none', 'Sem acesso'],
                                ['read', 'Leitura'],
                                ['write', 'Leitura/Escrita'],
                                ['admin', 'Admin'],
                              ] as const
                            ).map(([lvl, label]) => (
                              <button
                                key={lvl}
                                type="button"
                                disabled={!canManageMatrix || saving}
                                onClick={() => void handleUpdateMatrix(row.principal, lvl)}
                                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap disabled:opacity-60 ${
                                  current === lvl
                                    ? lvl === 'none'
                                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white'
                                      : 'bg-sky-700 text-white'
                                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                                }`}
                              >
                                {label}
                              </button>
                            ))}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* User Create/Edit Modal */}
      {userModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 overflow-y-auto"
        >
          <div className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl my-8">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                {editingUser ? `Editar conta ${editingUser.username}` : 'Provisionar usuário Samba'}
              </h3>
              <button
                type="button"
                onClick={() => setUserModalOpen(false)}
                className="text-slate-400"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleSaveUser} className="p-6 space-y-4">
              {!editingUser && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Username Linux/SMB
                  </label>
                  <input
                    type="text"
                    required
                    value={uUsername}
                    onChange={(e) => setUUsername(e.target.value)}
                    placeholder="ex.: maria.oliveira"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Nome completo
                </label>
                <input
                  type="text"
                  required
                  value={uFullName}
                  onChange={(e) => setUFullName(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  {editingUser
                    ? 'Nova senha SMB forte (deixe vazio para manter)'
                    : 'Senha SMB forte (mín. 8 caracteres)'}
                </label>
                <input
                  type="password"
                  required={!editingUser}
                  minLength={editingUser ? 0 : 8}
                  value={uPassword}
                  onChange={(e) => {
                    const next = e.target.value;
                    if (editingUser && uPassword.length === 0 && next.length > 0) {
                      setUMustChangePassword(true);
                    }
                    setUPassword(next);
                  }}
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
                {(!editingUser || uPassword.length > 0) && (
                  <PasswordStrengthChecklist
                    password={uPassword}
                    username={editingUser ? editingUser.username : uUsername}
                  />
                )}
              </div>

              <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3.5 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <label
                    htmlFor="samba-password-max-age"
                    className="text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Vida útil da senha (dias)
                  </label>
                  <span className="text-[11px] text-slate-500 dark:text-slate-400">
                    Padrão: 30 dias · 0 = sem expiração
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    id="samba-password-max-age"
                    type="number"
                    min={0}
                    max={3650}
                    value={uPasswordMaxAgeDays}
                    onChange={(e) => {
                      const val = Number.parseInt(e.target.value, 10);
                      setUPasswordMaxAgeDays(Number.isNaN(val) ? 0 : Math.max(0, Math.min(3650, val)));
                    }}
                    className="w-24 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm font-mono tabular-nums"
                  />
                  <div className="flex flex-wrap gap-1.5">
                    {PASSWORD_AGE_PRESETS.map((preset) => (
                      <button
                        key={preset.days}
                        type="button"
                        onClick={() => setUPasswordMaxAgeDays(preset.days)}
                        className={`rounded border px-2 py-1 text-xs font-medium transition-colors ${
                          uPasswordMaxAgeDays === preset.days
                            ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/60 text-sky-700 dark:text-sky-300'
                            : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800'
                        }`}
                      >
                        {preset.label}
                      </button>
                    ))}
                  </div>
                </div>
                <label className="flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 cursor-pointer pt-1">
                  <input
                    type="checkbox"
                    checked={uMustChangePassword}
                    onChange={(e) => setUMustChangePassword(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-300 text-sky-700"
                  />
                  Exigir troca da senha no primeiro/próximo acesso (pdbedit / chage -d 0)
                </label>
              </div>

              <div>
                <div className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                  Grupos POSIX associados
                </div>
                <div className="grid grid-cols-2 gap-2">
                  {groups.map((g) => (
                    <label
                      key={g.id}
                      className="inline-flex items-center gap-2 text-xs font-mono text-slate-700 dark:text-slate-300 cursor-pointer"
                    >
                      <input
                        type="checkbox"
                        checked={uGroups.includes(g.name)}
                        onChange={() =>
                          setUGroups((prev) =>
                            prev.includes(g.name)
                              ? prev.filter((item) => item !== g.name)
                              : [...prev, g.name]
                          )
                        }
                        className="h-4 w-4 rounded border-slate-300 text-sky-700"
                      />
                      @{g.name}
                    </label>
                  ))}
                </div>
              </div>

              {editingUser && (
                <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={uEnabled}
                    onChange={(e) => setUEnabled(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-300 text-sky-700"
                  />
                  Conta Samba habilitada (smbpasswd -e)
                </label>
              )}

              <div className="flex justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setUserModalOpen(false)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-sm font-medium text-white disabled:opacity-60"
                >
                  Salvar conta
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Group Create Modal */}
      {groupModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4"
        >
          <div className="w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                Novo grupo POSIX / Samba
              </h3>
              <button
                type="button"
                onClick={() => setGroupModalOpen(false)}
                className="text-slate-400"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleCreateGroup} className="p-6 space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Nome do grupo (sem @)
                </label>
                <input
                  type="text"
                  required
                  value={gName}
                  onChange={(e) => setGName(e.target.value)}
                  placeholder="ex.: comercial"
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Descrição
                </label>
                <input
                  type="text"
                  value={gDescription}
                  onChange={(e) => setGDescription(e.target.value)}
                  placeholder="Equipe com acesso aos compartilhamentos comerciais"
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <div className="flex justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setGroupModalOpen(false)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-sm font-medium text-white disabled:opacity-60"
                >
                  <Plus className="h-4 w-4" />
                  Criar grupo
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
