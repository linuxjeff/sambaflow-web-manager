import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Mail,
  Plus,
  ShieldCheck,
  ShieldOff,
  Trash2,
  UserPlus,
  Users,
  X,
} from 'lucide-react';
import type { MdnsStatus, SambaGroup, SambaShare, SambaUserAccount } from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import { apiRequest } from '../../services/api';
import { copyTextToClipboard } from '../../utils/clipboard';
import {
  generateStrongPassword,
  isStrongPassword,
  PasswordStrengthChecklist,
} from '../auth/PasswordStrengthChecklist';
import {
  CreateSambaUserWizardModal,
  type SimpleShareAccess,
  type WizardCreatedPayload,
} from './CreateSambaUserWizardModal';
import {
  resolveSystemAccessUrl,
  WelcomeEmailModal,
  type WelcomeEmailTarget,
} from './WelcomeEmailModal';

type AccessLevel = 'none' | 'read' | 'write' | 'admin';

const PASSWORD_AGE_PRESETS = [
  { label: '15d', days: 15 },
  { label: '30d (padrão)', days: 30 },
  { label: '60d', days: 60 },
  { label: '90d', days: 90 },
  { label: '180d', days: 180 },
  { label: 'Sem expiração', days: 0 },
];

function suggestUsername(fullName: string): string {
  return fullName
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9\s._-]/g, '')
    .replace(/\s+/g, '.')
    .replace(/^\.+|\.+$/g, '')
    .slice(0, 28);
}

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

function resolveDirectUserShareLevel(share: SambaShare, username: string): SimpleShareAccess {
  if (share.adminUsers.includes(username) || share.writeList.includes(username)) return 'write';
  if (share.readList.includes(username)) return 'read';
  if (share.validUsers.includes(username)) return share.readOnly ? 'read' : 'write';
  return 'none';
}

function getUserAccessibleShareNames(user: SambaUserAccount, shares: SambaShare[]): string[] {
  const principals = new Set([user.username, ...user.groups.map((g) => `@${g}`)]);
  return shares
    .filter((s) => {
      if (!s.enabled) return false;
      if (s.guestOk || s.validUsers.length === 0) return true;
      return (
        s.validUsers.some((p) => principals.has(p)) ||
        s.writeList.some((p) => principals.has(p)) ||
        s.readList.some((p) => principals.has(p)) ||
        s.adminUsers.some((p) => principals.has(p))
      );
    })
    .map((s) => s.name);
}

export function SambaUsersView() {
  const { token, user: currentUser, hasPermission, logout } = useAuth();
  const [tab, setTab] = useState<'users' | 'groups' | 'matrix'>('users');
  const [users, setUsers] = useState<SambaUserAccount[]>([]);
  const [groups, setGroups] = useState<SambaGroup[]>([]);
  const [shares, setShares] = useState<SambaShare[]>([]);
  const [shareRootPath, setShareRootPath] = useState<string>('/srv/samba');
  const [webAccessUsernames, setWebAccessUsernames] = useState<string[]>([]);
  const [twoFactorStatusByUsername, setTwoFactorStatusByUsername] = useState<
    Record<string, { enabled: boolean; enabledAt: string | null; panelUserId: string; isAdminProfile: boolean }>
  >({});
  const [requireAdminTwoFactor, setRequireAdminTwoFactor] = useState<boolean>(false);
  const [activeMdnsUrl, setActiveMdnsUrl] = useState<string | null>(null);
  // In-memory only (never persisted to DB, localStorage, or sessionStorage)
  const [tempPasswords, setTempPasswords] = useState<Record<string, string>>({});
  const [emailModalUserId, setEmailModalUserId] = useState<string | null>(null);
  const [resetConfirmUser, setResetConfirmUser] = useState<SambaUserAccount | null>(null);
  const [resetting2fa, setResetting2fa] = useState(false);
  const [selectedShareId, setSelectedShareId] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  // Step-by-step wizard for new users
  const [createWizardOpen, setCreateWizardOpen] = useState(false);

  // Edit existing user modal
  const [userModalOpen, setUserModalOpen] = useState(false);
  const [editingUser, setEditingUser] = useState<SambaUserAccount | null>(null);
  const [usernameTouched, setUsernameTouched] = useState(false);
  const [uUsername, setUUsername] = useState('');
  const [uFullName, setUFullName] = useState('');
  const [uPassword, setUPassword] = useState('');
  const [uConfirmPassword, setUConfirmPassword] = useState('');
  const [showUserPassword, setShowUserPassword] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);
  const [uGroups, setUGroups] = useState<string[]>([]);
  const [uEnabled, setUEnabled] = useState(true);
  const [uPasswordMaxAgeDays, setUPasswordMaxAgeDays] = useState(30);
  const [uMustChangePassword, setUMustChangePassword] = useState(true);
  const [uEnableWebAccess, setUEnableWebAccess] = useState(true);
  const [uShareAccess, setUShareAccess] = useState<Record<string, SimpleShareAccess>>({});
  const [showAdvancedUser, setShowAdvancedUser] = useState(false);
  const [createdSummary, setCreatedSummary] = useState<{
    username: string;
    webAccess: boolean;
    mustChangePassword: boolean;
    createdShareName?: string;
    accessibleSharesCount?: number;
    warning?: string;
  } | null>(null);
  const [copiedLogin, setCopiedLogin] = useState(false);
  const userFormRef = useRef<HTMLFormElement>(null);

  // Create group modal
  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [gName, setGName] = useState('');
  const [gDescription, setGDescription] = useState('');

  const canWriteUsers = hasPermission('users:write');
  const canWriteShares = hasPermission('shares:write');
  const canManageMatrix = hasPermission('permissions:manage');
  const canManageRbac = hasPermission('rbac:manage');

  const loadAll = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    try {
      const res = await apiRequest<{
        users: SambaUserAccount[];
        groups: SambaGroup[];
        shares: SambaShare[];
        shareRootPath?: string;
        webAccessUsernames?: string[];
        twoFactorStatusByUsername?: Record<
          string,
          { enabled: boolean; enabledAt: string | null; panelUserId: string; isAdminProfile: boolean }
        >;
        requireAdminTwoFactor?: boolean;
      }>('/api/samba', { token });
      setUsers(res.users);
      setGroups(res.groups);
      setShares(res.shares);
      if (res.shareRootPath) setShareRootPath(res.shareRootPath);
      setWebAccessUsernames(res.webAccessUsernames ?? []);
      setTwoFactorStatusByUsername(res.twoFactorStatusByUsername ?? {});
      setRequireAdminTwoFactor(Boolean(res.requireAdminTwoFactor));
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

  const openCreateUser = () => {
    setCreateWizardOpen(true);
  };

  const handleWizardCreated = async (summary: WizardCreatedPayload) => {
    setCreateWizardOpen(false);
    setCopiedLogin(false);
    setCreatedSummary(summary);
    if (summary.user?.id && summary.tempPassword) {
      setTempPasswords((prev) => ({ ...prev, [summary.user.id]: summary.tempPassword }));
    }
    setNotice({
      kind: 'ok',
      text: `Usuário "${summary.username}" criado${
        summary.createdShareName ? ` com compartilhamento dedicado [${summary.createdShareName}]` : ''
      }${summary.webAccess ? ' (Web + SMB)' : ' (somente SMB)'}.`,
    });
    await loadAll();
    if (summary.user?.id) {
      setEmailModalUserId(summary.user.id);
    }
  };

  const openEditUser = (u: SambaUserAccount, forceEnableWeb = false) => {
    setEditingUser(u);
    setUsernameTouched(true);
    setUUsername(u.username);
    setUFullName(u.fullName);
    setUPassword('');
    setUConfirmPassword('');
    setShowUserPassword(false);
    setModalError(null);
    setUGroups(u.groups);
    setUEnabled(u.enabled);
    setUPasswordMaxAgeDays(u.passwordMaxAgeDays ?? 30);
    setUMustChangePassword(u.mustChangePassword ?? false);
    setUEnableWebAccess(forceEnableWeb || webAccessUsernames.includes(u.username.toLowerCase()));
    const currentAccess: Record<string, SimpleShareAccess> = {};
    for (const s of shares) {
      currentAccess[s.id] = resolveDirectUserShareLevel(s, u.username);
    }
    setUShareAccess(currentAccess);
    setShowAdvancedUser(false);
    setUserModalOpen(true);
  };

  const requiresPasswordForWebActivation = Boolean(
    editingUser &&
      uEnableWebAccess &&
      !webAccessUsernames.includes(editingUser.username.toLowerCase())
  );

  const showModalValidationError = (msg: string) => {
    setModalError(msg);
    userFormRef.current?.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleSaveUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || saving) return;
    setModalError(null);

    const targetUsername = (editingUser ? editingUser.username : uUsername).trim().toLowerCase();
    const needsPassword = !editingUser || requiresPasswordForWebActivation || uPassword.length > 0;

    if (needsPassword && !isStrongPassword(uPassword, targetUsername)) {
      showModalValidationError(
        'A senha precisa cumprir todos os requisitos de senha forte (mínimo 8 caracteres, maiúscula, minúscula, número e símbolo, sem espaços e sem conter o login).'
      );
      return;
    }

    if (needsPassword && uPassword !== uConfirmPassword) {
      showModalValidationError('A confirmação de senha não confere com a senha digitada.');
      return;
    }

    setSaving(true);
    setNotice(null);
    try {
      if (editingUser) {
        const res = await apiRequest<{
          user: SambaUserAccount;
          webAccountLinked?: boolean;
          warning?: string;
        }>(`/api/samba/users/${editingUser.id}`, {
          method: 'PUT',
          token,
          body: {
            fullName: uFullName,
            groups: uGroups,
            enabled: uEnabled,
            password: uPassword || undefined,
            passwordMaxAgeDays: uPasswordMaxAgeDays,
            mustChangePassword: uMustChangePassword,
            enableWebAccess: uEnableWebAccess,
            shareAccess: uShareAccess,
          },
        });
        setNotice({
          kind: 'ok',
          text: res.warning
            ? `Usuário "${editingUser.username}" atualizado. Aviso: ${res.warning}`
            : `Usuário "${editingUser.username}" atualizado.`,
        });
        let openEmailForId: string | null = null;
        if (requiresPasswordForWebActivation || uPassword.length > 0) {
          setCopiedLogin(false);
          setCreatedSummary({
            username: editingUser.username,
            webAccess: Boolean(res.webAccountLinked ?? uEnableWebAccess),
            mustChangePassword: uMustChangePassword,
            warning: res.warning,
          });
          if (uPassword.length > 0) {
            setTempPasswords((prev) => ({ ...prev, [editingUser.id]: uPassword }));
            if (editingUser.username.toLowerCase() !== currentUser?.username.toLowerCase()) {
              openEmailForId = editingUser.id;
            }
          }
        }
        setUserModalOpen(false);
        await loadAll();
        if (openEmailForId) {
          setEmailModalUserId(openEmailForId);
        }
        return;
      } else {
        const res = await apiRequest<{
          user: SambaUserAccount;
          webAccountLinked: boolean;
          loginUsername?: string;
          warning?: string;
        }>('/api/samba/users', {
          method: 'POST',
          token,
          body: {
            username: targetUsername,
            fullName: uFullName,
            password: uPassword,
            primaryGroup: uGroups[0] || 'colaboradores',
            groups: uGroups,
            passwordMaxAgeDays: uPasswordMaxAgeDays,
            mustChangePassword: uMustChangePassword,
            enableWebAccess: uEnableWebAccess,
            shareAccess: uShareAccess,
          },
        });
        const savedLogin = res.loginUsername || res.user?.username || targetUsername;
        if (res.user?.id && uPassword) {
          setTempPasswords((prev) => ({ ...prev, [res.user.id]: uPassword }));
        }
        setCopiedLogin(false);
        setCreatedSummary({
          username: savedLogin,
          webAccess: Boolean(res.webAccountLinked),
          mustChangePassword: uMustChangePassword,
          warning: res.warning,
        });
        setNotice({
          kind: 'ok',
          text: `Usuário "${savedLogin}" criado${
            res.webAccountLinked ? ' com acesso via Web e SMB' : ' (somente SMB)'
          }.`,
        });
        setUserModalOpen(false);
        await loadAll();
        if (res.user?.id) {
          setEmailModalUserId(res.user.id);
        }
        return;
      }
    } catch (err) {
      showModalValidationError(err instanceof Error ? err.message : 'Erro ao salvar usuário.');
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteUser = async (u: SambaUserAccount) => {
    if (!token) return;
    setNotice(null);
    try {
      await apiRequest(`/api/samba/users/${u.id}`, { method: 'DELETE', token });
      setTempPasswords((prev) => {
        if (!(u.id in prev)) return prev;
        const next = { ...prev };
        delete next[u.id];
        return next;
      });
      if (emailModalUserId === u.id) {
        setEmailModalUserId(null);
      }
      setNotice({ kind: 'ok', text: `Usuário "${u.username}" removido.` });
      await loadAll();
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao excluir usuário.',
      });
    }
  };

  const handleGenerateTempPassword = async (targetUser: SambaUserAccount, newPassword: string) => {
    if (!token) return;
    const res = await apiRequest<{ user: SambaUserAccount; warning?: string }>(
      `/api/samba/users/${targetUser.id}`,
      {
        method: 'PUT',
        token,
        body: {
          password: newPassword,
          mustChangePassword: true,
        },
      }
    );
    setTempPasswords((prev) => ({ ...prev, [targetUser.id]: newPassword }));
    setNotice({
      kind: 'ok',
      text: res.warning
        ? `Nova senha temporária gerada para "${targetUser.username}" (troca obrigatória no próximo acesso). Aviso: ${res.warning}`
        : `Nova senha temporária gerada para "${targetUser.username}" (troca obrigatória no próximo acesso).`,
    });
    await loadAll();
  };

  const emailModalUser = useMemo(
    () => (emailModalUserId ? users.find((u) => u.id === emailModalUserId) ?? null : null),
    [emailModalUserId, users]
  );

  const emailModalTarget: WelcomeEmailTarget | null = useMemo(() => {
    if (!emailModalUser) return null;
    const lowerUser = emailModalUser.username.toLowerCase();
    const hasWeb = webAccessUsernames.includes(lowerUser);
    const twoFactorInfo = twoFactorStatusByUsername[lowerUser];
    const twoFactorState = twoFactorInfo?.enabled
      ? 'enabled'
      : twoFactorInfo?.isAdminProfile && requireAdminTwoFactor
        ? 'required'
        : 'optional';

    return {
      id: emailModalUser.id,
      username: emailModalUser.username,
      displayName: emailModalUser.fullName || emailModalUser.username,
      roleLabel: hasWeb ? 'Arquivos Web + Rede SMB' : 'Somente Rede SMB',
      mustChangePassword: Boolean(emailModalUser.mustChangePassword),
      twoFactorState,
      isCurrentUser: lowerUser === (currentUser?.username ?? '').toLowerCase(),
      canResetPassword: canWriteUsers,
      accessibleShares: getUserAccessibleShareNames(emailModalUser, shares),
    };
  }, [
    emailModalUser,
    webAccessUsernames,
    twoFactorStatusByUsername,
    requireAdminTwoFactor,
    currentUser?.username,
    canWriteUsers,
    shares,
  ]);

  const handleConfirmReset2fa = async () => {
    if (!token || !resetConfirmUser || resetting2fa) return;
    setResetting2fa(true);
    setNotice(null);
    try {
      const res = await apiRequest<{ ok: boolean; selfReset?: boolean }>(
        `/api/samba/users/${resetConfirmUser.id}/reset-2fa`,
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
      await loadAll();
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
      setNotice({ kind: 'ok', text: `Grupo "@${gName}" criado.` });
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
        text: `Permissão de "${principal}" em [${selectedShare.name}] atualizada.`,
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

      {createdSummary && (
        <div className="rounded-lg border border-sky-200 dark:border-sky-900 bg-sky-50/70 dark:bg-sky-950/30 px-4 py-3.5 text-sm">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="font-semibold text-slate-900 dark:text-white">
                Conta pronta para acesso: <span className="font-mono text-sky-800 dark:text-sky-300">{createdSummary.username}</span>
              </div>
              <div className="text-xs text-slate-600 dark:text-slate-400">
                {createdSummary.webAccess
                  ? createdSummary.mustChangePassword
                    ? 'Acesso Web ativo. No primeiro login, o sistema solicitará a troca obrigatória para uma senha pessoal forte.'
                    : 'Acesso Web ativo e liberado para entrada imediata.'
                  : 'Conta criada somente para SMB (sem login Web). Para liberar acesso Web, clique em Ativar Web.'}
              </div>
              {(createdSummary.createdShareName ||
                typeof createdSummary.accessibleSharesCount === 'number') && (
                <div className="text-xs text-slate-700 dark:text-slate-300">
                  {createdSummary.createdShareName && (
                    <span>
                      Compartilhamento dedicado{' '}
                      <strong className="font-mono text-sky-800 dark:text-sky-300">
                        [{createdSummary.createdShareName}]
                      </strong>{' '}
                      criado.{' '}
                    </span>
                  )}
                  {typeof createdSummary.accessibleSharesCount === 'number' && (
                    <span>
                      Total de pastas acessíveis: <strong>{createdSummary.accessibleSharesCount}</strong>.
                    </span>
                  )}
                </div>
              )}
              {createdSummary.warning && (
                <div className="text-xs text-amber-700 dark:text-amber-400">
                  {createdSummary.warning}
                </div>
              )}
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => {
                  void copyTextToClipboard(createdSummary.username).then((ok) => {
                    if (ok) setCopiedLogin(true);
                  });
                }}
                className="inline-flex items-center gap-1.5 rounded-md border border-sky-300 dark:border-sky-800 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-sky-800 dark:text-sky-300 hover:bg-sky-50 dark:hover:bg-slate-800"
              >
                {copiedLogin ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedLogin ? 'Login copiado' : 'Copiar login'}
              </button>
              <button
                type="button"
                onClick={() => setCreatedSummary(null)}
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
            { id: 'users' as const, label: `Usuários (${users.length})` },
            { id: 'groups' as const, label: `Grupos (${groups.length})` },
            { id: 'matrix' as const, label: 'Matriz Avançada' },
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
              Novo grupo
            </button>
          )}
          {canWriteUsers && tab !== 'groups' && (
            <button
              type="button"
              onClick={openCreateUser}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-3.5 py-2 text-xs font-medium text-white whitespace-nowrap"
            >
              <UserPlus className="h-3.5 w-3.5" />
              Novo usuário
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
                <th className="px-4 py-3">Pastas liberadas</th>
                <th className="px-4 py-3">Acesso</th>
                <th className="px-4 py-3">Política de Senha</th>
                <th className="px-4 py-3">2FA</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-5 py-3 text-right">Ações</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {loading ? (
                <tr>
                  <td colSpan={7} className="px-5 py-8 text-center text-slate-500">
                    Carregando usuários...
                  </td>
                </tr>
              ) : (
                users.map((u) => {
                  const pwdStatus = computeSambaPasswordStatus(u);
                  const lowerUser = u.username.toLowerCase();
                  const hasWeb = webAccessUsernames.includes(lowerUser);
                  const twoFactorInfo = twoFactorStatusByUsername[lowerUser];
                  const canResetThisUser2fa = Boolean(
                    canWriteUsers &&
                      twoFactorInfo?.enabled &&
                      (!twoFactorInfo.isAdminProfile || canManageRbac)
                  );
                  const shareNames = getUserAccessibleShareNames(u, shares);
                  return (
                    <tr key={u.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                      <td className="px-5 py-3.5">
                        <div className="font-mono text-xs font-semibold text-slate-900 dark:text-white">
                          {u.username}
                        </div>
                        <div className="text-xs text-slate-500 dark:text-slate-400">
                          {u.fullName}
                          {u.groups.length > 0 && (
                            <span className="ml-1.5 font-mono text-[11px] text-slate-400">
                              · {u.groups.map((g) => `@${g}`).join(', ')}
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 font-mono text-xs text-slate-700 dark:text-slate-300">
                        {shareNames.length > 0 ? shareNames.join(' · ') : 'Nenhuma pasta'}
                      </td>
                      <td className="px-4 py-3.5 text-xs whitespace-nowrap">
                        <span
                          className={
                            hasWeb
                              ? 'text-sky-700 dark:text-sky-400 font-medium'
                              : 'text-slate-500 dark:text-slate-400'
                          }
                        >
                          {hasWeb ? 'Web + Rede SMB' : 'Somente SMB'}
                        </span>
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
                      <td className="px-4 py-3.5 text-xs whitespace-nowrap">
                        {!hasWeb && !twoFactorInfo ? (
                          <span className="text-slate-400">—</span>
                        ) : twoFactorInfo?.enabled ? (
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
                            u.enabled
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : 'text-amber-700 dark:text-amber-400'
                          }
                        >
                          {u.enabled ? 'Ativo' : 'Bloqueado'}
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
                          {canWriteUsers && (
                            <>
                              {canResetThisUser2fa && (
                                <button
                                  type="button"
                                  onClick={() => setResetConfirmUser(u)}
                                  className="inline-flex items-center gap-1 rounded border border-amber-300 dark:border-amber-800 bg-amber-50/70 dark:bg-amber-950/30 px-2.5 py-1 text-xs font-medium text-amber-800 dark:text-amber-300 hover:bg-amber-100 dark:hover:bg-amber-950/60"
                                >
                                  <ShieldOff className="h-3 w-3" />
                                  Resetar 2FA
                                </button>
                              )}
                              {!hasWeb && u.enabled && (
                                <button
                                  type="button"
                                  onClick={() => openEditUser(u, true)}
                                  className="rounded border border-sky-200 dark:border-sky-800 bg-sky-50/70 dark:bg-sky-950/40 px-2.5 py-1 text-xs font-medium text-sky-800 dark:text-sky-300 hover:bg-sky-100 dark:hover:bg-sky-900/50"
                                >
                                  Ativar Web
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => openEditUser(u)}
                                className="rounded border border-slate-200 dark:border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                              >
                                Editar
                              </button>
                              <button
                                type="button"
                                onClick={() => void handleDeleteUser(u)}
                                className="inline-flex items-center gap-1 rounded border border-red-200 dark:border-red-900/70 px-2.5 py-1 text-xs font-medium text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40"
                              >
                                <Trash2 className="h-3 w-3" />
                                Excluir
                              </button>
                            </>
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
                  A chave do autenticador e os códigos de recuperação de{' '}
                  <strong>{resetConfirmUser.fullName}</strong> serão removidos, e{' '}
                  <strong>todas as sessões anteriores desse usuário serão encerradas</strong>. Ele
                  poderá entrar novamente com senha e configurar um novo autenticador.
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
                Ajuste rápido de permissões em lote para uma pasta específica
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
                    <th className="px-5 py-3">Entidade</th>
                    <th className="px-4 py-3">Tipo</th>
                    <th className="px-5 py-3 text-right">Nível em [{selectedShare.name}]</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                  {[
                    ...groups.map((g) => ({
                      principal: `@${g.name}`,
                      label: g.description,
                      kind: 'Grupo',
                    })),
                    ...users.map((u) => ({
                      principal: u.username,
                      label: u.fullName,
                      kind: 'Usuário',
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

      {/* Step-by-Step New Samba User Wizard */}
      {createWizardOpen && token && (
        <CreateSambaUserWizardModal
          token={token}
          existingUsers={users}
          groups={groups}
          shares={shares}
          shareRootPath={shareRootPath}
          canWriteShares={canWriteShares}
          onClose={() => setCreateWizardOpen(false)}
          onCreated={handleWizardCreated}
        />
      )}

      {/* Edit Existing User Modal */}
      {userModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 overflow-y-auto"
        >
          <div className="w-full max-w-xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl my-8">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  {editingUser ? `Editar usuário ${editingUser.username}` : 'Novo usuário de compartilhamento'}
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Crie o login, defina a senha e marque as pastas liberadas em uma única tela.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setUserModalOpen(false)}
                className="text-slate-400 hover:text-slate-600"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <form
              ref={userFormRef}
              onSubmit={handleSaveUser}
              autoComplete="off"
              className="p-6 space-y-5 max-h-[80vh] overflow-y-auto"
            >
              {modalError && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/50 px-3.5 py-2.5 text-xs text-red-700 dark:text-red-300"
                >
                  <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                  <span>{modalError}</span>
                </div>
              )}

              {/* Step 1: Identity & Password */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Nome completo
                  </label>
                  <input
                    type="text"
                    name="samba_fullname"
                    autoComplete="off"
                    required
                    value={uFullName}
                    onChange={(e) => {
                      const val = e.target.value;
                      setUFullName(val);
                      if (!editingUser && !usernameTouched) {
                        setUUsername(suggestUsername(val));
                      }
                    }}
                    placeholder="ex.: Maria Oliveira"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Usuário (login)
                  </label>
                  <input
                    type="text"
                    name="samba_login_new"
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    required
                    disabled={Boolean(editingUser)}
                    value={uUsername}
                    onChange={(e) => {
                      setUsernameTouched(true);
                      setUUsername(e.target.value.replace(/\s+/g, '.').toLowerCase());
                    }}
                    placeholder="ex.: maria.oliveira"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono disabled:opacity-60"
                  />
                  {!editingUser && uUsername.trim() && (
                    <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                      Login exato para entrar:{' '}
                      <span className="font-mono font-medium text-slate-700 dark:text-slate-300">
                        {uUsername.trim().toLowerCase()}
                      </span>
                    </p>
                  )}
                </div>
              </div>

              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    {editingUser
                      ? requiresPasswordForWebActivation
                        ? 'Defina uma senha forte para ativar o acesso Web'
                        : 'Redefinir senha (deixe vazio para manter a atual)'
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
                      name="samba_new_password"
                      autoComplete="new-password"
                      required={!editingUser || requiresPasswordForWebActivation}
                      minLength={!editingUser || requiresPasswordForWebActivation ? 8 : 0}
                      value={uPassword}
                      onChange={(e) => {
                        const next = e.target.value;
                        if (editingUser && uPassword.length === 0 && next.length > 0) {
                          setUMustChangePassword(true);
                        }
                        setUPassword(next);
                      }}
                      placeholder={
                        editingUser && !requiresPasswordForWebActivation
                          ? 'Opcional'
                          : 'Digite uma senha forte'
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
                      name="samba_confirm_password"
                      autoComplete="new-password"
                      required={!editingUser || requiresPasswordForWebActivation || uPassword.length > 0}
                      value={uConfirmPassword}
                      onChange={(e) => setUConfirmPassword(e.target.value)}
                      placeholder="Confirmar senha"
                      className="block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                    />
                  </div>
                </div>

                {requiresPasswordForWebActivation && uPassword.length === 0 && (
                  <p className="text-[11px] text-amber-700 dark:text-amber-400">
                    Esta conta existia apenas no Samba. Informe uma senha forte para liberar o login
                    em Arquivos Web.
                  </p>
                )}

                {(!editingUser || requiresPasswordForWebActivation || uPassword.length > 0) && (
                  <PasswordStrengthChecklist
                    password={uPassword}
                    username={editingUser ? editingUser.username : uUsername}
                  />
                )}
              </div>

              {/* Step 2: Direct Share Access Selector */}
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  Pastas que este usuário pode acessar
                </div>
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 divide-y divide-slate-100 dark:divide-slate-800/80 max-h-48 overflow-y-auto">
                  {shares.length === 0 ? (
                    <div className="p-4 text-xs text-slate-500 text-center">
                      Nenhum compartilhamento criado ainda.
                    </div>
                  ) : (
                    shares.map((s) => {
                      const current = uShareAccess[s.id] ?? 'none';
                      return (
                        <div
                          key={s.id}
                          className="flex items-center justify-between gap-3 px-3.5 py-2.5"
                        >
                          <div className="min-w-0">
                            <div className="font-mono text-xs font-semibold text-slate-900 dark:text-white truncate">
                              [{s.name}]
                            </div>
                            {s.comment && (
                              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                                {s.comment}
                              </div>
                            )}
                          </div>
                          <div className="inline-flex items-center gap-0.5 rounded-md bg-slate-100 dark:bg-slate-800 p-0.5 shrink-0">
                            {(
                              [
                                ['none', 'Sem acesso'],
                                ['read', 'Leitura'],
                                ['write', 'Leitura/Escrita'],
                              ] as const
                            ).map(([lvl, label]) => (
                              <button
                                key={lvl}
                                type="button"
                                onClick={() =>
                                  setUShareAccess((prev) => ({ ...prev, [s.id]: lvl }))
                                }
                                className={`px-2 py-1 text-[11px] font-medium rounded transition-colors whitespace-nowrap ${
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
                        </div>
                      );
                    })
                  )}
                </div>
              </div>

              {/* Step 3: Web Access Toggle */}
              <label className="flex items-start gap-2.5 rounded-lg border border-slate-200 dark:border-slate-800 p-3.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={uEnableWebAccess}
                  onChange={(e) => setUEnableWebAccess(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-700"
                />
                <span className="text-xs">
                  <span className="font-semibold text-slate-900 dark:text-white block">
                    Permitir acesso pelo navegador (Arquivos Web)
                  </span>
                  <span className="text-slate-500 dark:text-slate-400">
                    O usuário poderá fazer login neste painel para baixar e enviar arquivos apenas
                    nas pastas liberadas acima.
                  </span>
                </span>
              </label>

              {/* Collapsible Advanced Options: Password Policy & POSIX Groups */}
              <div className="border-t border-slate-200 dark:border-slate-800 pt-3">
                <button
                  type="button"
                  onClick={() => setShowAdvancedUser((prev) => !prev)}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                >
                  {showAdvancedUser ? (
                    <ChevronUp className="h-3.5 w-3.5" />
                  ) : (
                    <ChevronDown className="h-3.5 w-3.5" />
                  )}
                  Opções avançadas (validade da senha: {uPasswordMaxAgeDays === 0 ? 'sem expiração' : `${uPasswordMaxAgeDays} dias`}, grupos POSIX)
                </button>

                {showAdvancedUser && (
                  <div className="mt-4 space-y-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 p-4">
                    <div className="space-y-2.5">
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
                            setUPasswordMaxAgeDays(
                              Number.isNaN(val) ? 0 : Math.max(0, Math.min(3650, val))
                            );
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
                        Exigir troca da senha no primeiro/próximo acesso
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
                        Conta habilitada (desmarcar bloqueia acesso Web e SMB)
                      </label>
                    )}
                  </div>
                )}
              </div>

              {modalError && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/50 px-3.5 py-2.5 text-xs text-red-700 dark:text-red-300"
                >
                  <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                  <span>{modalError}</span>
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
                  {saving ? 'Salvando...' : editingUser ? 'Salvar alterações' : 'Criar usuário'}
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
                Novo grupo de acesso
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
