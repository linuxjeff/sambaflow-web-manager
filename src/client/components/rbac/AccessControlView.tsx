import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Mail,
  Pencil,
  Plus,
  Save,
  ShieldCheck,
  ShieldOff,
  SlidersHorizontal,
  Trash2,
  UserPlus,
  Users,
  X,
} from 'lucide-react';
import {
  type AccessGroup,
  type AdminProfile,
  type AuthenticatedUser,
  DEFAULT_MAX_CONCURRENT_SESSIONS,
  DEFAULT_SESSION_IDLE_TIMEOUT_MINUTES,
  type GlobalSessionPolicy,
  MAX_MAX_CONCURRENT_SESSIONS,
  MAX_SESSION_IDLE_TIMEOUT_MINUTES,
  type MdnsStatus,
  type PermissionKey,
  type PermissionMeta,
  SESSION_MAX_LIFETIME_HOURS,
} from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import { apiRequest, buildReauthPayload } from '../../services/api';
import { copyTextToClipboard } from '../../utils/clipboard';
import {
  generateStrongPassword,
  isStrongPassword,
  PasswordStrengthChecklist,
} from '../auth/PasswordStrengthChecklist';
import {
  resolveSystemAccessUrl,
  WelcomeEmailModal,
  type WelcomeEmailTarget,
} from '../users/WelcomeEmailModal';
import {
  CONCURRENT_SESSION_PRESETS,
  formatConcurrentLabel,
  formatIdleLabel,
  IDLE_TIMEOUT_PRESETS,
  SessionPolicyModal,
  validateConcurrentInput,
  validateIdleInput,
} from './SessionPolicyModal';

const PASSWORD_AGE_PRESETS = [
  { label: '15d', days: 15 },
  { label: '30d (padrão)', days: 30 },
  { label: '60d', days: 60 },
  { label: '90d', days: 90 },
  { label: '180d', days: 180 },
  { label: 'Sem expiração', days: 0 },
];

interface RbacOverviewResponse {
  catalog: PermissionMeta[];
  profiles: AdminProfile[];
  groups: AccessGroup[];
  users: AuthenticatedUser[];
  sessionPolicy: GlobalSessionPolicy;
  customSessionUsersCount: number;
}

export function AccessControlView() {
  const { token, user: currentUser, refreshUser, logout } = useAuth();
  const [tab, setTab] = useState<'users' | 'profiles' | 'groups'>('users');
  const [data, setData] = useState<RbacOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [resetConfirmUser, setResetConfirmUser] = useState<AuthenticatedUser | null>(null);
  const [resetting2fa, setResetting2fa] = useState(false);
  const [activeMdnsUrl, setActiveMdnsUrl] = useState<string | null>(null);
  // In-memory only (never persisted to DB, localStorage, or sessionStorage)
  const [tempPasswords, setTempPasswords] = useState<Record<string, string>>({});
  const [emailModalUserId, setEmailModalUserId] = useState<string | null>(null);

  // Global & individual session policy controls
  const [globalIdleInput, setGlobalIdleInput] = useState<string>(
    String(DEFAULT_SESSION_IDLE_TIMEOUT_MINUTES)
  );
  const [globalMaxInput, setGlobalMaxInput] = useState<string>(
    String(DEFAULT_MAX_CONCURRENT_SESSIONS)
  );
  const [globalRequireAdmin2fa, setGlobalRequireAdmin2fa] = useState<boolean>(false);
  const [globalPolicyReauth, setGlobalPolicyReauth] = useState<string>('');
  const [savingGlobalSession, setSavingGlobalSession] = useState(false);
  const [sessionPolicyUser, setSessionPolicyUser] = useState<AuthenticatedUser | null>(null);

  // Panel user modal
  const [userModalOpen, setUserModalOpen] = useState(false);
  const [editingUser, setEditingUser] = useState<AuthenticatedUser | null>(null);
  const [uUsername, setUUsername] = useState('');
  const [uFullName, setUFullName] = useState('');
  const [uEmail, setUEmail] = useState('');
  const [uPassword, setUPassword] = useState('');
  const [uConfirmPassword, setUConfirmPassword] = useState('');
  const [showUserPassword, setShowUserPassword] = useState(false);
  const [userModalError, setUserModalError] = useState<string | null>(null);
  const [uProfileId, setUProfileId] = useState('profile-samba-operator');
  const [uGroupIds, setUGroupIds] = useState<string[]>([]);
  const [uActive, setUActive] = useState(true);
  const [uPasswordMaxAgeDays, setUPasswordMaxAgeDays] = useState(30);
  const [uMustChangePassword, setUMustChangePassword] = useState(true);
  const [createdOperator, setCreatedOperator] = useState<{
    username: string;
    email: string;
    mustChangePassword: boolean;
  } | null>(null);
  const [copiedOperatorLogin, setCopiedOperatorLogin] = useState(false);
  const userFormRef = useRef<HTMLFormElement>(null);

  // Profile / Group modal (shared structured permission editor)
  const [roleModalKind, setRoleModalKind] = useState<'profile' | 'group' | null>(null);
  const [editingRoleId, setEditingRoleId] = useState<string | null>(null);
  const [roleName, setRoleName] = useState('');
  const [roleDescription, setRoleDescription] = useState('');
  const [rolePermissions, setRolePermissions] = useState<PermissionKey[]>([]);

  const loadRbac = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    try {
      const res = await apiRequest<RbacOverviewResponse>('/api/rbac/overview', { token });
      setData(res);
      if (res.sessionPolicy) {
        setGlobalIdleInput(String(res.sessionPolicy.sessionIdleTimeoutMinutes));
        setGlobalMaxInput(String(res.sessionPolicy.maxConcurrentSessions));
        setGlobalRequireAdmin2fa(Boolean(res.sessionPolicy.requireAdminTwoFactor));
      }
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao carregar controle de acesso.',
      });
    } finally {
      setLoading(false);
    }
  }, [token]);

  const handleSaveGlobalSessionPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || savingGlobalSession) return;
    setNotice(null);

    const idleCheck = validateIdleInput(globalIdleInput);
    if (!idleCheck.valid) {
      setNotice({ kind: 'err', text: idleCheck.error });
      return;
    }
    const maxCheck = validateConcurrentInput(globalMaxInput);
    if (!maxCheck.valid) {
      setNotice({ kind: 'err', text: maxCheck.error });
      return;
    }
    if (!globalPolicyReauth.trim()) {
      setNotice({
        kind: 'err',
        text: 'Confirme sua senha atual (ou código 2FA) antes de salvar a política global de sessão e segurança.',
      });
      return;
    }

    setSavingGlobalSession(true);
    try {
      const res = await apiRequest<{
        sessionPolicy: GlobalSessionPolicy;
        evictedSessionsCount: number;
        idleExpiredCount: number;
      }>('/api/rbac/session-policy', {
        method: 'PUT',
        token,
        body: {
          sessionIdleTimeoutMinutes: idleCheck.value,
          maxConcurrentSessions: maxCheck.value,
          requireAdminTwoFactor: globalRequireAdmin2fa,
          ...buildReauthPayload(globalPolicyReauth, currentUser?.twoFactorEnabled),
        },
      });
      setGlobalPolicyReauth('');
      const details: string[] = [];
      if (res.evictedSessionsCount > 0) {
        details.push(`${res.evictedSessionsCount} sessão(ões) excedente(s) encerrada(s)`);
      }
      if (res.idleExpiredCount > 0) {
        details.push(`${res.idleExpiredCount} sessão(ões) inativa(s) encerrada(s)`);
      }
      setNotice({
        kind: 'ok',
        text: `Padrão global salvo (${formatIdleLabel(res.sessionPolicy.sessionIdleTimeoutMinutes)} · ${formatConcurrentLabel(res.sessionPolicy.maxConcurrentSessions)} · 2FA p/ admins: ${res.sessionPolicy.requireAdminTwoFactor ? 'obrigatório' : 'opcional'}).${details.length > 0 ? ` ${details.join(' e ')}.` : ''}`,
      });
      await loadRbac();
      await refreshUser({ backgroundSync: true });
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao salvar política global de sessão.',
      });
    } finally {
      setSavingGlobalSession(false);
    }
  };

  useEffect(() => {
    void loadRbac();
  }, [loadRbac]);

  useEffect(() => {
    if (!token) return;
    let active = true;
    void apiRequest<{ mdns: MdnsStatus }>('/api/system/mdns', { token })
      .then((res) => {
        if (!active) return;
        setActiveMdnsUrl(res.mdns?.active && res.mdns.url ? res.mdns.url : null);
      })
      .catch(() => {
        if (active) setActiveMdnsUrl(null);
      });
    return () => {
      active = false;
    };
  }, [token]);

  const catalogByCategory = useMemo(() => {
    const map = new Map<string, PermissionMeta[]>();
    for (const item of data?.catalog ?? []) {
      const existing = map.get(item.category) ?? [];
      existing.push(item);
      map.set(item.category, existing);
    }
    return Array.from(map.entries());
  }, [data?.catalog]);

  // Compute preview of effective permissions when creating/editing a panel user
  const previewEffectiveCount = useMemo(() => {
    if (!data) return 0;
    const set = new Set<PermissionKey>();
    const prof = data.profiles.find((p) => p.id === uProfileId);
    if (prof) prof.permissions.forEach((p) => set.add(p));
    for (const gid of uGroupIds) {
      const grp = data.groups.find((g) => g.id === gid);
      if (grp) grp.permissions.forEach((p) => set.add(p));
    }
    return set.size;
  }, [data, uProfileId, uGroupIds]);

  const openCreateUser = () => {
    setEditingUser(null);
    setUUsername('');
    setUFullName('');
    setUEmail('');
    setUPassword('');
    setUConfirmPassword('');
    setShowUserPassword(false);
    setUserModalError(null);
    setUProfileId(data?.profiles[1]?.id || 'profile-super-admin');
    setUGroupIds([]);
    setUActive(true);
    setUPasswordMaxAgeDays(30);
    setUMustChangePassword(true);
    setUserModalOpen(true);
  };

  const openEditUser = (u: AuthenticatedUser) => {
    setEditingUser(u);
    setUUsername(u.username);
    setUFullName(u.fullName);
    setUEmail(u.email);
    setUPassword('');
    setUConfirmPassword('');
    setShowUserPassword(false);
    setUserModalError(null);
    setUProfileId(u.profileId);
    setUGroupIds(u.groupIds);
    setUActive(u.active);
    setUPasswordMaxAgeDays(u.passwordMaxAgeDays ?? 30);
    setUMustChangePassword(u.mustChangePassword ?? false);
    setUserModalOpen(true);
  };

  const showUserModalError = (msg: string) => {
    setUserModalError(msg);
    userFormRef.current?.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleSaveUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || saving) return;
    setUserModalError(null);

    const targetUsername = (editingUser ? editingUser.username : uUsername).trim().toLowerCase();
    const needsPassword = !editingUser || uPassword.length > 0;
    if (needsPassword && !isStrongPassword(uPassword, targetUsername)) {
      showUserModalError(
        'A senha precisa cumprir todos os requisitos de senha forte (mínimo 8 caracteres, maiúscula, minúscula, número e símbolo, sem espaços e sem conter o login).'
      );
      return;
    }
    if (needsPassword && uPassword !== uConfirmPassword) {
      showUserModalError('A confirmação de senha não confere com a senha digitada.');
      return;
    }

    setSaving(true);
    setNotice(null);
    try {
      let openEmailForId: string | null = null;
      if (editingUser) {
        await apiRequest(`/api/rbac/users/${editingUser.id}`, {
          method: 'PUT',
          token,
          body: {
            fullName: uFullName,
            email: uEmail,
            profileId: uProfileId,
            groupIds: uGroupIds,
            active: uActive,
            password: uPassword || undefined,
            passwordMaxAgeDays: uPasswordMaxAgeDays,
            mustChangePassword: uMustChangePassword,
          },
        });
        setNotice({ kind: 'ok', text: `Operador "${editingUser.username}" atualizado.` });
        if (uPassword.length > 0 && editingUser.id !== currentUser?.id) {
          setTempPasswords((prev) => ({ ...prev, [editingUser.id]: uPassword }));
          openEmailForId = editingUser.id;
        }
        if (editingUser.id === currentUser?.id) {
          await refreshUser();
        }
      } else {
        const res = await apiRequest<{ user: AuthenticatedUser }>('/api/rbac/users', {
          method: 'POST',
          token,
          body: {
            username: targetUsername,
            fullName: uFullName,
            email: uEmail,
            password: uPassword,
            profileId: uProfileId,
            groupIds: uGroupIds,
            passwordMaxAgeDays: uPasswordMaxAgeDays,
            mustChangePassword: uMustChangePassword,
          },
        });
        const savedLogin = res.user?.username || targetUsername;
        if (res.user?.id && uPassword) {
          setTempPasswords((prev) => ({ ...prev, [res.user.id]: uPassword }));
          openEmailForId = res.user.id;
        }
        setCopiedOperatorLogin(false);
        setCreatedOperator({
          username: savedLogin,
          email: res.user?.email || uEmail.trim(),
          mustChangePassword: uMustChangePassword,
        });
        setNotice({
          kind: 'ok',
          text: `Operador "${savedLogin}" criado com política de senha (${
            uPasswordMaxAgeDays === 0 ? 'sem expiração' : `${uPasswordMaxAgeDays} dias`
          }).`,
        });
      }
      setUserModalOpen(false);
      await loadRbac();
      if (openEmailForId) {
        setEmailModalUserId(openEmailForId);
      }
    } catch (err) {
      showUserModalError(err instanceof Error ? err.message : 'Erro ao salvar operador.');
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteUser = async (u: AuthenticatedUser) => {
    if (!token) return;
    setNotice(null);
    try {
      await apiRequest(`/api/rbac/users/${u.id}`, { method: 'DELETE', token });
      setTempPasswords((prev) => {
        if (!(u.id in prev)) return prev;
        const next = { ...prev };
        delete next[u.id];
        return next;
      });
      if (emailModalUserId === u.id) {
        setEmailModalUserId(null);
      }
      setNotice({ kind: 'ok', text: `Conta "${u.username}" removida.` });
      await loadRbac();
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao remover conta.',
      });
    }
  };

  const handleGenerateTempPassword = async (targetUser: AuthenticatedUser, newPassword: string) => {
    if (!token) return;
    await apiRequest(`/api/rbac/users/${targetUser.id}`, {
      method: 'PUT',
      token,
      body: {
        password: newPassword,
        mustChangePassword: true,
      },
    });
    setTempPasswords((prev) => ({ ...prev, [targetUser.id]: newPassword }));
    setNotice({
      kind: 'ok',
      text: `Nova senha temporária gerada para "${targetUser.username}" (troca obrigatória no próximo acesso).`,
    });
    await loadRbac();
  };

  const emailModalUser = useMemo(
    () => (emailModalUserId ? data?.users.find((u) => u.id === emailModalUserId) ?? null : null),
    [emailModalUserId, data?.users]
  );

  const emailModalTarget: WelcomeEmailTarget | null = useMemo(() => {
    if (!emailModalUser) return null;
    const requiresAdmin2fa = Boolean(data?.sessionPolicy?.requireAdminTwoFactor);
    const isAdminAccount = emailModalUser.profileId !== 'profile-web-files';
    const twoFactorState = emailModalUser.twoFactorEnabled
      ? 'enabled'
      : emailModalUser.twoFactorSetupRequired || (requiresAdmin2fa && isAdminAccount)
        ? 'required'
        : 'optional';

    return {
      id: emailModalUser.id,
      username: emailModalUser.username,
      displayName: emailModalUser.fullName || emailModalUser.username,
      roleLabel: emailModalUser.profileName,
      mustChangePassword: Boolean(emailModalUser.mustChangePassword),
      twoFactorState,
      isCurrentUser: emailModalUser.id === currentUser?.id,
      canResetPassword: true,
    };
  }, [emailModalUser, data?.sessionPolicy?.requireAdminTwoFactor, currentUser?.id]);

  const handleConfirmReset2fa = async () => {
    if (!token || !resetConfirmUser || resetting2fa) return;
    setResetting2fa(true);
    setNotice(null);
    try {
      const res = await apiRequest<{ ok: boolean; selfReset?: boolean }>(
        `/api/rbac/users/${resetConfirmUser.id}/reset-2fa`,
        { method: 'POST', token }
      );
      const targetUsername = resetConfirmUser.username;
      setResetConfirmUser(null);
      if (res.selfReset) {
        await logout();
        return;
      }
      setNotice({
        kind: 'ok',
        text: `2FA de "${targetUsername}" resetado com sucesso. Todas as sessões anteriores foram encerradas.`,
      });
      await loadRbac();
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao resetar 2FA do usuário.',
      });
      setResetConfirmUser(null);
    } finally {
      setResetting2fa(false);
    }
  };

  const openRoleModal = (
    kind: 'profile' | 'group',
    existing?: AdminProfile | AccessGroup
  ) => {
    setRoleModalKind(kind);
    if (existing) {
      setEditingRoleId(existing.id);
      setRoleName(existing.name);
      setRoleDescription(existing.description);
      setRolePermissions([...existing.permissions]);
    } else {
      setEditingRoleId(null);
      setRoleName('');
      setRoleDescription('');
      setRolePermissions(['shares:read', 'logs:read']);
    }
  };

  const toggleRolePermission = (key: PermissionKey) => {
    setRolePermissions((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
    );
  };

  const handleSaveRole = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || !roleModalKind) return;
    setSaving(true);
    setNotice(null);
    const baseEndpoint = roleModalKind === 'profile' ? '/api/rbac/profiles' : '/api/rbac/groups';

    try {
      if (editingRoleId) {
        await apiRequest(`${baseEndpoint}/${editingRoleId}`, {
          method: 'PUT',
          token,
          body: {
            name: roleName,
            description: roleDescription,
            permissions: rolePermissions,
          },
        });
        setNotice({
          kind: 'ok',
          text: `${roleModalKind === 'profile' ? 'Perfil administrativo' : 'Grupo de permissão'} "${roleName}" atualizado.`,
        });
      } else {
        await apiRequest(baseEndpoint, {
          method: 'POST',
          token,
          body: {
            name: roleName,
            description: roleDescription,
            permissions: rolePermissions,
          },
        });
        setNotice({
          kind: 'ok',
          text: `${roleModalKind === 'profile' ? 'Perfil administrativo' : 'Grupo de permissão'} "${roleName}" criado.`,
        });
      }
      setRoleModalKind(null);
      await loadRbac();
      await refreshUser();
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao salvar permissões.',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteRole = async (kind: 'profile' | 'group', id: string, name: string) => {
    if (!token) return;
    setNotice(null);
    const endpoint =
      kind === 'profile' ? `/api/rbac/profiles/${id}` : `/api/rbac/groups/${id}`;
    try {
      await apiRequest(endpoint, { method: 'DELETE', token });
      setNotice({ kind: 'ok', text: `"${name}" removido com sucesso.` });
      await loadRbac();
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao excluir item.',
      });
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

      {createdOperator && (
        <div className="rounded-lg border border-sky-200 dark:border-sky-900 bg-sky-50/70 dark:bg-sky-950/30 px-4 py-3.5 text-sm">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="font-semibold text-slate-900 dark:text-white">
                Operador pronto para acesso:{' '}
                <span className="font-mono text-sky-800 dark:text-sky-300">
                  {createdOperator.username}
                </span>
              </div>
              <div className="text-xs text-slate-600 dark:text-slate-400">
                Entre com o login <span className="font-mono">{createdOperator.username}</span>
                {createdOperator.email ? ` ou e-mail ${createdOperator.email}` : ''}.{' '}
                {createdOperator.mustChangePassword
                  ? 'No primeiro acesso será obrigatória a troca para uma senha pessoal forte.'
                  : 'Conta liberada para acesso imediato.'}
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => {
                  void copyTextToClipboard(createdOperator.username).then((ok) => {
                    if (ok) setCopiedOperatorLogin(true);
                  });
                }}
                className="inline-flex items-center gap-1.5 rounded-md border border-sky-300 dark:border-sky-800 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-sky-800 dark:text-sky-300 hover:bg-sky-50 dark:hover:bg-slate-800"
              >
                {copiedOperatorLogin ? (
                  <Check className="h-3.5 w-3.5" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
                {copiedOperatorLogin ? 'Login copiado' : 'Copiar login'}
              </button>
              <button
                type="button"
                onClick={() => setCreatedOperator(null)}
                className="text-xs text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 px-1.5 py-1"
              >
                Fechar
              </button>
            </div>
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="inline-flex items-center gap-1 rounded-lg bg-slate-200/70 dark:bg-slate-800/80 p-1">
          {[
            { id: 'users' as const, label: `Operadores (${data?.users.length ?? 0})` },
            { id: 'profiles' as const, label: `Perfis Administrativos (${data?.profiles.length ?? 0})` },
            { id: 'groups' as const, label: `Grupos de Permissão (${data?.groups.length ?? 0})` },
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

        <div>
          {tab === 'users' && (
            <button
              type="button"
              onClick={openCreateUser}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-3.5 py-2 text-xs font-medium text-white whitespace-nowrap"
            >
              <UserPlus className="h-3.5 w-3.5" />
              Novo operador do painel
            </button>
          )}
          {tab === 'profiles' && (
            <button
              type="button"
              onClick={() => openRoleModal('profile')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-3.5 py-2 text-xs font-medium text-white whitespace-nowrap"
            >
              <Plus className="h-3.5 w-3.5" />
              Novo perfil administrativo
            </button>
          )}
          {tab === 'groups' && (
            <button
              type="button"
              onClick={() => openRoleModal('group')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-3.5 py-2 text-xs font-medium text-white whitespace-nowrap"
            >
              <Plus className="h-3.5 w-3.5" />
              Novo grupo de permissão
            </button>
          )}
        </div>
      </div>

      {/* Tab 1: Panel Users + Global Session Policy Card */}
      {tab === 'users' && (
        <div className="space-y-5">
          {/* Top Card: Global Session & Inactivity Policy */}
          <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
            <form onSubmit={handleSaveGlobalSessionPolicy} className="space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                    <SlidersHorizontal className="h-4 w-4 text-sky-700 dark:text-sky-400" />
                    Controle de Sessão e Inatividade (Padrão Global)
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Aplicado automaticamente a todos os usuários sem regra individual, com validação autoritativa no servidor e sincronização em tempo real.
                  </p>
                </div>

                <div className="flex items-center gap-3">
                  <span className="text-xs font-medium text-slate-600 dark:text-slate-300 bg-slate-100 dark:bg-slate-800 px-2.5 py-1 rounded-md whitespace-nowrap">
                    {(data?.customSessionUsersCount ?? 0) === 1
                      ? '1 usuário com regra individual'
                      : `${data?.customSessionUsersCount ?? 0} usuários com regra individual`}
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2 border-t border-slate-100 dark:border-slate-800">
                {/* Global Inactivity Timeout */}
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 p-3.5 space-y-2.5">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-200">
                    <Clock className="h-3.5 w-3.5 text-sky-700 dark:text-sky-400" />
                    Tempo de inatividade para encerrar a sessão
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {IDLE_TIMEOUT_PRESETS.map((preset) => {
                      const active = globalIdleInput.trim() === String(preset.value);
                      return (
                        <button
                          key={preset.value}
                          type="button"
                          onClick={() => setGlobalIdleInput(String(preset.value))}
                          className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                            active
                              ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/60 text-sky-800 dark:text-sky-300'
                              : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                          }`}
                        >
                          {preset.label}
                        </button>
                      );
                    })}
                  </div>
                  <div className="flex items-center gap-2 pt-0.5">
                    <input
                      type="number"
                      aria-label="Tempo global de inatividade em minutos"
                      min={0}
                      max={MAX_SESSION_IDLE_TIMEOUT_MINUTES}
                      step={1}
                      value={globalIdleInput}
                      onChange={(e) => setGlobalIdleInput(e.target.value)}
                      className="w-24 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1 text-xs font-mono text-slate-900 dark:text-slate-100"
                    />
                    <span className="text-[11px] text-slate-500 dark:text-slate-400">
                      min (0 = desativado, mantém validade máxima de {SESSION_MAX_LIFETIME_HOURS}h; ou 5–720)
                    </span>
                  </div>
                </div>

                {/* Global Max Concurrent Sessions */}
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 p-3.5 space-y-2.5">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-200">
                    <Users className="h-3.5 w-3.5 text-sky-700 dark:text-sky-400" />
                    Máximo de sessões simultâneas por usuário
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {CONCURRENT_SESSION_PRESETS.map((preset) => {
                      const active = globalMaxInput.trim() === String(preset.value);
                      return (
                        <button
                          key={preset.value}
                          type="button"
                          onClick={() => setGlobalMaxInput(String(preset.value))}
                          className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                            active
                              ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/60 text-sky-800 dark:text-sky-300'
                              : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                          }`}
                        >
                          {preset.label}
                        </button>
                      );
                    })}
                  </div>
                  <div className="flex items-center gap-2 pt-0.5">
                    <input
                      type="number"
                      aria-label="Limite global de sessões simultâneas"
                      min={0}
                      max={MAX_MAX_CONCURRENT_SESSIONS}
                      step={1}
                      value={globalMaxInput}
                      onChange={(e) => setGlobalMaxInput(e.target.value)}
                      className="w-24 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1 text-xs font-mono text-slate-900 dark:text-slate-100"
                    />
                    <span className="text-[11px] text-slate-500 dark:text-slate-400">
                      acessos simultâneos (0 = ilimitado; ou 1–20 — encerra as mais antigas)
                    </span>
                  </div>
                </div>
              </div>

              {/* Mandatory Admin 2FA Policy */}
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 p-3.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={globalRequireAdmin2fa}
                    onChange={(e) => setGlobalRequireAdmin2fa(e.target.checked)}
                    className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-700 focus:ring-sky-600"
                  />
                  <div className="text-xs">
                    <div className="font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                      <ShieldCheck className="h-3.5 w-3.5 text-sky-700 dark:text-sky-400" />
                      Exigir 2FA obrigatório para todos os administradores
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                      Contas com permissão administrativa sem 2FA ativo serão redirecionadas para
                      configurar o autenticador antes de usar o painel e não poderão desativar o 2FA.
                    </p>
                    {currentUser &&
                      currentUser.id !== 'env-super-admin' &&
                      !currentUser.twoFactorEnabled && (
                        <p className="text-[11px] text-amber-700 dark:text-amber-400 mt-1 font-medium">
                          Ative o 2FA na sua própria conta (menu lateral) antes de habilitar esta
                          regra para evitar bloqueio.
                        </p>
                      )}
                  </div>
                </label>
              </div>

              {/* Admin Identity Confirmation + Save */}
              <div className="pt-3 border-t border-slate-100 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                <div className="flex flex-col sm:flex-row sm:items-center gap-2 flex-1">
                  <label
                    htmlFor="global-policy-reauth"
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 whitespace-nowrap"
                  >
                    <KeyRound className="h-3.5 w-3.5 text-sky-700 dark:text-sky-400" />
                    Confirmar identidade:
                  </label>
                  <input
                    id="global-policy-reauth"
                    type="password"
                    autoComplete="current-password"
                    value={globalPolicyReauth}
                    onChange={(e) => setGlobalPolicyReauth(e.target.value)}
                    placeholder={
                      currentUser?.twoFactorEnabled
                        ? 'Sua senha atual ou código 2FA (6 dígitos)'
                        : 'Digite sua senha atual para salvar'
                    }
                    className="w-full sm:max-w-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                  />
                </div>
                <button
                  type="submit"
                  disabled={savingGlobalSession || loading || !globalPolicyReauth.trim()}
                  className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-60 px-4 py-2 text-xs font-medium text-white whitespace-nowrap"
                >
                  <Save className="h-3.5 w-3.5" />
                  {savingGlobalSession ? 'Salvando...' : 'Salvar padrão global'}
                </button>
              </div>
            </form>
          </section>

          <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="px-5 py-3">Operador</th>
                  <th className="px-4 py-3">Perfil Administrativo</th>
                  <th className="px-4 py-3">Grupos de Permissão</th>
                  <th className="px-4 py-3 text-right">Permissões efetivas</th>
                  <th className="px-4 py-3">Política de Senha</th>
                  <th className="px-4 py-3">Sessão</th>
                  <th className="px-4 py-3">2FA</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-5 py-3 text-right">Ações</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {loading ? (
                  <tr>
                    <td colSpan={9} className="px-5 py-8 text-center text-slate-500">
                      Carregando operadores...
                    </td>
                  </tr>
                ) : !data || data.users.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="px-5 py-8 text-center text-slate-500">
                      Nenhuma conta cadastrada no banco local.
                    </td>
                  </tr>
                ) : (
                  data.users.map((u) => {
                    const ageLabel =
                      u.passwordMaxAgeDays === 0 ? 'Sem expiração' : `${u.passwordMaxAgeDays}d`;
                    let policyState = 'Válida';
                    let policyTone = 'text-slate-500 dark:text-slate-400';

                    if (u.mustChangePassword) {
                      policyState = 'Troca 1º acesso';
                      policyTone = 'text-amber-700 dark:text-amber-400 font-medium';
                    } else if (u.passwordExpired) {
                      policyState = 'Expirada';
                      policyTone = 'text-red-700 dark:text-red-400 font-medium';
                    } else if (u.passwordDaysRemaining !== null) {
                      policyState = `Expira em ${u.passwordDaysRemaining}d`;
                      policyTone =
                        u.passwordDaysRemaining <= 5
                          ? 'text-amber-700 dark:text-amber-400 font-medium'
                          : 'text-slate-500 dark:text-slate-400';
                    }

                    const isCustomSession =
                      u.sessionIdleTimeoutMinutes !== null || u.maxConcurrentSessions !== null;
                    const effIdle = u.effectiveSessionPolicy?.idleTimeoutMinutes ?? 60;
                    const effMax = u.effectiveSessionPolicy?.maxConcurrentSessions ?? 3;

                    return (
                      <tr key={u.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                        <td className="px-5 py-3.5">
                          <div className="font-mono text-xs font-semibold text-slate-900 dark:text-white">
                            {u.username}
                          </div>
                          <div className="text-xs text-slate-500 dark:text-slate-400">
                            {u.fullName} · {u.email}
                          </div>
                        </td>
                        <td className="px-4 py-3.5 text-xs font-medium text-slate-800 dark:text-slate-200">
                          {u.profileName}
                        </td>
                        <td className="px-4 py-3.5 text-xs text-slate-600 dark:text-slate-400">
                          {u.groupNames.length > 0 ? u.groupNames.join(' · ') : 'Nenhum grupo extra'}
                        </td>
                        <td className="px-4 py-3.5 text-right font-mono text-xs text-slate-700 dark:text-slate-300 tabular-nums">
                          {u.effectivePermissions.length}/{data.catalog.length}
                        </td>
                        <td className="px-4 py-3.5 text-xs whitespace-nowrap tabular-nums">
                          <span className="font-mono text-slate-700 dark:text-slate-300">
                            {ageLabel}
                          </span>
                          <span className="mx-1.5 text-slate-300 dark:text-slate-700" aria-hidden="true">
                            ·
                          </span>
                          <span className={policyTone}>{policyState}</span>
                        </td>
                        <td className="px-4 py-3.5 text-xs whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => setSessionPolicyUser(u)}
                            className="group text-left rounded-md px-2 py-1 -mx-2 -my-1 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                            title="Clique para configurar a regra de sessão deste usuário"
                          >
                            <div className="flex items-center gap-1.5">
                              <span
                                className={
                                  isCustomSession
                                    ? 'font-semibold text-sky-700 dark:text-sky-400'
                                    : 'font-medium text-slate-700 dark:text-slate-300'
                                }
                              >
                                {isCustomSession ? 'Personalizado' : 'Padrão global'}
                              </span>
                              <Pencil className="h-3 w-3 text-slate-400 opacity-0 group-hover:opacity-100 transition-opacity" />
                            </div>
                            <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                              {formatIdleLabel(effIdle)} · {formatConcurrentLabel(effMax)}
                            </div>
                          </button>
                        </td>
                        <td className="px-4 py-3.5 text-xs whitespace-nowrap">
                          {u.twoFactorEnabled ? (
                            <span className="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-400">
                              <ShieldCheck className="h-3.5 w-3.5" />
                              2FA ativo
                            </span>
                          ) : (
                            <span className="text-slate-500 dark:text-slate-400">Sem 2FA</span>
                          )}
                        </td>
                        <td className="px-4 py-3.5 text-xs font-medium whitespace-nowrap">
                          <span
                            className={
                              u.active
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : 'text-red-700 dark:text-red-400'
                            }
                          >
                            {u.active ? 'Ativo' : 'Desativado'}
                          </span>
                        </td>
                        <td className="px-5 py-3.5 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              onClick={() => setEmailModalUserId(u.id)}
                              className="inline-flex items-center gap-1 rounded border border-sky-200 dark:border-sky-800 bg-sky-50/70 dark:bg-sky-950/30 px-2.5 py-1 text-xs font-medium text-sky-800 dark:text-sky-300 hover:bg-sky-100 dark:hover:bg-sky-900/50"
                            >
                              <Mail className="h-3 w-3" />
                              E-mail
                            </button>
                            {u.twoFactorEnabled && (
                              <button
                                type="button"
                                onClick={() => setResetConfirmUser(u)}
                                className="inline-flex items-center gap-1 rounded border border-amber-300 dark:border-amber-800 bg-amber-50/70 dark:bg-amber-950/30 px-2.5 py-1 text-xs font-medium text-amber-800 dark:text-amber-300 hover:bg-amber-100 dark:hover:bg-amber-950/60"
                              >
                                <ShieldOff className="h-3 w-3" />
                                Resetar 2FA
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => openEditUser(u)}
                              className="inline-flex items-center gap-1 rounded border border-slate-200 dark:border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                            >
                              <Pencil className="h-3 w-3" />
                              Editar
                            </button>
                            {u.id !== currentUser?.id && (
                              <button
                                type="button"
                                onClick={() => void handleDeleteUser(u)}
                                className="inline-flex items-center gap-1 rounded border border-red-200 dark:border-red-900/70 px-2.5 py-1 text-xs font-medium text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40"
                              >
                                <Trash2 className="h-3 w-3" />
                                Excluir
                              </button>
                            )}
                          </div>
                        </td>
                    </tr>
                  );
                })
              )}
              </tbody>
            </table>
          </section>
        </div>
      )}

      {/* Admin 2FA Reset Confirmation Modal */}
      {resetConfirmUser && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4"
        >
          <div className="w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl p-6 space-y-4">
            <div className="flex items-start gap-3">
              <div className="h-9 w-9 rounded-lg bg-amber-100 dark:bg-amber-950/60 text-amber-700 dark:text-amber-400 flex items-center justify-center shrink-0">
                <ShieldOff className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  Resetar 2FA de {resetConfirmUser.username}?
                </h3>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  A chave TOTP e todos os códigos de recuperação de{' '}
                  <strong>{resetConfirmUser.fullName}</strong> serão removidos, e{' '}
                  <strong>todas as sessões ativas desse usuário serão encerradas imediatamente</strong>.
                  Ele voltará a entrar apenas com senha até configurar um novo autenticador.
                </p>
              </div>
            </div>
            <div className="flex justify-end gap-2.5 pt-2 border-t border-slate-200 dark:border-slate-800">
              <button
                type="button"
                disabled={resetting2fa}
                onClick={() => setResetConfirmUser(null)}
                className="rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Cancelar
              </button>
              <button
                type="button"
                disabled={resetting2fa}
                onClick={() => void handleConfirmReset2fa()}
                className="rounded-lg bg-amber-600 hover:bg-amber-700 disabled:opacity-60 px-3.5 py-2 text-xs font-medium text-white"
              >
                {resetting2fa ? 'Resetando...' : 'Confirmar reset de 2FA'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Tab 2: Administrative Profiles */}
      {tab === 'profiles' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {data?.profiles.map((prof) => (
            <article
              key={prof.id}
              className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 flex flex-col justify-between"
            >
              <div>
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                      {prof.name}
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                      {prof.description}
                    </p>
                  </div>
                  <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                    {prof.permissions.length} permissões
                  </span>
                </div>

                <div className="mt-4 pt-4 border-t border-slate-100 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400 font-mono leading-relaxed">
                  {prof.permissions.join(' · ')}
                </div>
              </div>

              <div className="mt-5 flex items-center justify-between pt-3 border-t border-slate-100 dark:border-slate-800 text-xs">
                <span className="text-slate-400">
                  {prof.isSystem ? 'Perfil padrão do sistema' : 'Perfil personalizado'}
                </span>
                <div className="flex items-center gap-2">
                  {prof.id !== 'profile-super-admin' && (
                    <button
                      type="button"
                      onClick={() => openRoleModal('profile', prof)}
                      className="rounded border border-slate-200 dark:border-slate-700 px-2.5 py-1 font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                    >
                      Editar permissões
                    </button>
                  )}
                  {!prof.isSystem && (
                    <button
                      type="button"
                      onClick={() => void handleDeleteRole('profile', prof.id, prof.name)}
                      className="rounded border border-red-200 dark:border-red-900 px-2.5 py-1 font-medium text-red-700 dark:text-red-400"
                    >
                      Remover
                    </button>
                  )}
                </div>
              </div>
            </article>
          ))}
        </div>
      )}

      {/* Tab 3: Permission Groups */}
      {tab === 'groups' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {data?.groups.map((grp) => (
            <article
              key={grp.id}
              className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 flex flex-col justify-between"
            >
              <div>
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                      {grp.name}
                    </h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                      {grp.description}
                    </p>
                  </div>
                  <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                    {grp.permissions.length} permissões
                  </span>
                </div>

                <div className="mt-4 pt-4 border-t border-slate-100 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400 font-mono leading-relaxed">
                  {grp.permissions.join(' · ')}
                </div>
              </div>

              <div className="mt-5 flex items-center justify-end gap-2 pt-3 border-t border-slate-100 dark:border-slate-800 text-xs">
                <button
                  type="button"
                  onClick={() => openRoleModal('group', grp)}
                  className="rounded border border-slate-200 dark:border-slate-700 px-2.5 py-1 font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  Editar grupo
                </button>
                <button
                  type="button"
                  onClick={() => void handleDeleteRole('group', grp.id, grp.name)}
                  className="rounded border border-red-200 dark:border-red-900 px-2.5 py-1 font-medium text-red-700 dark:text-red-400"
                >
                  Excluir
                </button>
              </div>
            </article>
          ))}
        </div>
      )}

      {/* Panel User Create/Edit Modal */}
      {userModalOpen && data && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 overflow-y-auto"
        >
          <div className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl my-8">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                {editingUser ? `Editar operador ${editingUser.username}` : 'Novo operador do painel'}
              </h3>
              <button type="button" onClick={() => setUserModalOpen(false)} className="text-slate-400">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form
              ref={userFormRef}
              onSubmit={handleSaveUser}
              autoComplete="off"
              className="p-6 space-y-4 max-h-[80vh] overflow-y-auto"
            >
              {userModalError && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/50 px-3.5 py-2.5 text-xs text-red-700 dark:text-red-300"
                >
                  <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                  <span>{userModalError}</span>
                </div>
              )}

              {!editingUser && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Usuário de acesso
                  </label>
                  <input
                    type="text"
                    name="rbac_new_username"
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    required
                    value={uUsername}
                    onChange={(e) => setUUsername(e.target.value.replace(/\s+/g, '.').toLowerCase())}
                    placeholder="ex.: carlos.ops"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Nome completo
                  </label>
                  <input
                    type="text"
                    name="rbac_fullname"
                    autoComplete="off"
                    required
                    value={uFullName}
                    onChange={(e) => setUFullName(e.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    E-mail
                  </label>
                  <input
                    type="email"
                    name="rbac_email"
                    autoComplete="off"
                    required
                    value={uEmail}
                    onChange={(e) => setUEmail(e.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                  />
                </div>
              </div>

              <div className="space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    {editingUser
                      ? 'Redefinir senha temporária (opcional)'
                      : 'Senha inicial forte (mín. 8 caracteres)'}
                  </label>
                  <button
                    type="button"
                    onClick={() => {
                      const generated = generateStrongPassword(12);
                      setUPassword(generated);
                      setUConfirmPassword(generated);
                      setShowUserPassword(true);
                      if (editingUser) setUMustChangePassword(true);
                    }}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap"
                  >
                    <KeyRound className="h-3 w-3" />
                    Gerar senha forte
                  </button>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="relative">
                    <input
                      type={showUserPassword ? 'text' : 'password'}
                      name="rbac_new_password"
                      autoComplete="new-password"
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
                      placeholder={
                        editingUser ? 'Deixe vazio para manter a atual' : 'Senha forte inicial'
                      }
                      className="block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 pr-10 text-sm"
                    />
                    <button
                      type="button"
                      onClick={() => setShowUserPassword((v) => !v)}
                      aria-label={showUserPassword ? 'Ocultar senha' : 'Mostrar senha'}
                      className="absolute inset-y-0 right-0 flex items-center px-2.5 text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200"
                    >
                      {showUserPassword ? (
                        <EyeOff className="h-4 w-4" />
                      ) : (
                        <Eye className="h-4 w-4" />
                      )}
                    </button>
                  </div>
                  <div>
                    <input
                      type={showUserPassword ? 'text' : 'password'}
                      name="rbac_confirm_password"
                      autoComplete="new-password"
                      required={!editingUser || uPassword.length > 0}
                      value={uConfirmPassword}
                      onChange={(e) => setUConfirmPassword(e.target.value)}
                      placeholder="Confirmar senha"
                      className="block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                    />
                  </div>
                </div>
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
                    htmlFor="rbac-password-max-age"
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
                    id="rbac-password-max-age"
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
                  Exigir troca obrigatória da senha no primeiro/próximo acesso
                </label>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Perfil Administrativo base
                </label>
                <select
                  value={uProfileId}
                  onChange={(e) => setUProfileId(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                >
                  {data.profiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.permissions.length} permissões)
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Grupos de permissão adicionais (soma de privilégios)
                  </span>
                  <span className="font-mono text-xs text-sky-700 dark:text-sky-400 tabular-nums">
                    Total efetivo: {previewEffectiveCount}/{data.catalog.length}
                  </span>
                </div>
                <div className="space-y-2 rounded-lg border border-slate-200 dark:border-slate-800 p-3">
                  {data.groups.map((g) => (
                    <label
                      key={g.id}
                      className="flex items-start gap-2.5 text-xs cursor-pointer"
                    >
                      <input
                        type="checkbox"
                        checked={uGroupIds.includes(g.id)}
                        onChange={() =>
                          setUGroupIds((prev) =>
                            prev.includes(g.id)
                              ? prev.filter((id) => id !== g.id)
                              : [...prev, g.id]
                          )
                        }
                        className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-700"
                      />
                      <span>
                        <span className="font-medium text-slate-900 dark:text-slate-100">
                          {g.name}
                        </span>
                        <span className="block text-slate-500 dark:text-slate-400">
                          {g.description}
                        </span>
                      </span>
                    </label>
                  ))}
                </div>
              </div>

              {editingUser && (
                <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={uActive}
                    onChange={(e) => setUActive(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-300 text-sky-700"
                  />
                  Conta ativa (desmarcar revoga imediatamente sessões abertas)
                </label>
              )}

              {userModalError && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/50 px-3.5 py-2.5 text-xs text-red-700 dark:text-red-300"
                >
                  <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                  <span>{userModalError}</span>
                </div>
              )}

              <div className="flex justify-end gap-2.5 pt-3 border-t border-slate-200 dark:border-slate-800">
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
                  {saving ? 'Salvando...' : 'Salvar operador'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Profile / Group Permission Matrix Modal */}
      {roleModalKind && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 overflow-y-auto"
        >
          <div className="w-full max-w-2xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl my-8">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                {editingRoleId ? 'Editar' : 'Criar'}{' '}
                {roleModalKind === 'profile' ? 'Perfil Administrativo' : 'Grupo de Permissão'}
              </h3>
              <button
                type="button"
                onClick={() => setRoleModalKind(null)}
                className="text-slate-400"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleSaveRole} className="p-6 space-y-5 max-h-[80vh] overflow-y-auto">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Nome
                  </label>
                  <input
                    type="text"
                    required
                    value={roleName}
                    onChange={(e) => setRoleName(e.target.value)}
                    placeholder={
                      roleModalKind === 'profile'
                        ? 'ex.: Gestor de Storage'
                        : 'ex.: Plantão de Infraestrutura'
                    }
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Descrição
                  </label>
                  <input
                    type="text"
                    value={roleDescription}
                    onChange={(e) => setRoleDescription(e.target.value)}
                    placeholder="Escopo operacional desta função"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                  />
                </div>
              </div>

              <div className="space-y-4">
                {catalogByCategory.map(([category, perms]) => (
                  <div
                    key={category}
                    className="rounded-lg border border-slate-200 dark:border-slate-800 p-4"
                  >
                    <h4 className="text-xs font-semibold text-slate-900 dark:text-white mb-3">
                      {category}
                    </h4>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      {perms.map((perm) => (
                        <label
                          key={perm.key}
                          className="flex items-start gap-2.5 text-xs cursor-pointer"
                        >
                          <input
                            type="checkbox"
                            checked={rolePermissions.includes(perm.key)}
                            onChange={() => toggleRolePermission(perm.key)}
                            className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-700"
                          />
                          <span>
                            <span className="font-medium text-slate-800 dark:text-slate-200 block">
                              {perm.label}
                            </span>
                            <span className="text-slate-500 dark:text-slate-400">
                              {perm.description}
                            </span>
                          </span>
                        </label>
                      ))}
                    </div>
                  </div>
                ))}
              </div>

              <div className="flex justify-end gap-2.5 pt-3 border-t border-slate-200 dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => setRoleModalKind(null)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-sm font-medium text-white disabled:opacity-60"
                >
                  Salvar permissões
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
      {sessionPolicyUser && token && data?.sessionPolicy && (
        <SessionPolicyModal
          user={sessionPolicyUser}
          globalPolicy={data.sessionPolicy}
          token={token}
          onClose={() => setSessionPolicyUser(null)}
          onSaved={(result) => {
            const eff = result.user.effectiveSessionPolicy;
            const details: string[] = [];
            if (result.evictedSessionsCount > 0) {
              details.push(`${result.evictedSessionsCount} sessão(ões) excedente(s) encerrada(s)`);
            }
            if (result.idleExpiredCount > 0) {
              details.push(`${result.idleExpiredCount} sessão(ões) inativa(s) encerrada(s)`);
            }
            const isCustom =
              result.user.sessionIdleTimeoutMinutes !== null ||
              result.user.maxConcurrentSessions !== null;
            setNotice({
              kind: 'ok',
              text: `Regra de sessão de "${result.user.username}" atualizada (${isCustom ? 'Personalizado' : 'Padrão global'}: ${formatIdleLabel(eff.idleTimeoutMinutes)} · ${formatConcurrentLabel(eff.maxConcurrentSessions)}).${details.length > 0 ? ` ${details.join(' e ')}.` : ''}`,
            });
            setSessionPolicyUser(null);
            void loadRbac();
            if (currentUser?.id === result.user.id) {
              void refreshUser({ backgroundSync: true });
            }
          }}
        />
      )}

      {/* Welcome Email Credentials Modal */}
      {emailModalTarget && emailModalUser && (
        <WelcomeEmailModal
          target={emailModalTarget}
          tempPassword={tempPasswords[emailModalUser.id]}
          accessUrl={resolveSystemAccessUrl(activeMdnsUrl)}
          onGenerateTempPassword={(newPassword) =>
            handleGenerateTempPassword(emailModalUser, newPassword)
          }
          onClose={() => setEmailModalUserId(null)}
        />
      )}
    </div>
  );
}
