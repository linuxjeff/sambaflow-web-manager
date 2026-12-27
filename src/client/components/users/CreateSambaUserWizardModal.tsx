import React, { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  ClipboardCheck,
  Eye,
  EyeOff,
  FolderPlus,
  Globe,
  HardDrive,
  KeyRound,
  Lock,
  Search,
  Shield,
  User,
  UserPlus,
  X,
} from 'lucide-react';
import type { SambaGroup, SambaShare, SambaUserAccount } from '../../../shared/types';
import { apiRequest } from '../../services/api';
import {
  generateStrongPassword,
  isStrongPassword,
  PasswordStrengthChecklist,
} from '../auth/PasswordStrengthChecklist';

export type SimpleShareAccess = 'none' | 'read' | 'write';
type EffectiveAccessLevel = 'none' | 'read' | 'write' | 'admin';

const UNIX_NAME_RE = /^[a-z_][a-z0-9._-]{1,31}$/;
const SHARE_NAME_RE = /^[a-zA-Z0-9._-]{1,48}$/;
const RESERVED_SHARES = new Set(['global', 'homes', 'printers', 'print$', 'ipc$']);

const PASSWORD_AGE_PRESETS = [
  { label: '15d', days: 15 },
  { label: '30d (padrão)', days: 30 },
  { label: '60d', days: 60 },
  { label: '90d', days: 90 },
  { label: '180d', days: 180 },
  { label: 'Sem expiração', days: 0 },
];

const LEVEL_RANK: Record<EffectiveAccessLevel, number> = {
  none: 0,
  read: 1,
  write: 2,
  admin: 3,
};

const LEVEL_LABEL: Record<EffectiveAccessLevel, string> = {
  none: 'Sem acesso',
  read: 'Somente leitura',
  write: 'Leitura e escrita',
  admin: 'Administrador',
};

const WIZARD_STEPS = [
  { id: 1, shortLabel: 'Conta e Senha', title: 'Identidade e credenciais', icon: User },
  { id: 2, shortLabel: 'Política e Grupos', title: 'Política de senha e grupos POSIX', icon: Shield },
  { id: 3, shortLabel: 'Pasta Própria', title: 'Compartilhamento dedicado', icon: FolderPlus },
  { id: 4, shortLabel: 'Pastas Existentes', title: 'Acesso a compartilhamentos existentes', icon: HardDrive },
  { id: 5, shortLabel: 'Revisão', title: 'Revisar e confirmar criação', icon: ClipboardCheck },
] as const;

function suggestUsername(fullName: string): string {
  return fullName
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9\s._-]/g, '')
    .replace(/\s+/g, '.')
    .replace(/^[^a-z_]+/, '')
    .replace(/\.+$/g, '')
    .slice(0, 28);
}

function validateClientShareName(name: string): string | null {
  const trimmed = name.trim();
  if (!SHARE_NAME_RE.test(trimmed)) {
    return 'Use apenas letras, números, ".", "_" ou "-" (1 a 48 caracteres).';
  }
  if (RESERVED_SHARES.has(trimmed.toLowerCase())) {
    return `O nome "${trimmed}" é reservado pelo Samba.`;
  }
  return null;
}

function resolveGroupLevelOnShare(share: SambaShare, groupName: string): EffectiveAccessLevel {
  const principal = `@${groupName}`;
  if (share.adminUsers.includes(principal)) return 'admin';
  if (share.writeList.includes(principal)) return 'write';
  if (share.readList.includes(principal)) return 'read';
  if (share.validUsers.includes(principal)) return share.readOnly ? 'read' : 'write';
  return 'none';
}

interface EffectiveShareSummary {
  effectiveLevel: EffectiveAccessLevel;
  directLevel: SimpleShareAccess;
  inheritedGroups: Array<{ group: string; level: EffectiveAccessLevel }>;
  isPublicOpen: boolean;
  publicLevel: EffectiveAccessLevel;
  disabled: boolean;
  sources: string[];
}

function computeEffectiveShareAccess(
  share: SambaShare,
  selectedGroups: string[],
  directLevel: SimpleShareAccess
): EffectiveShareSummary {
  const inheritedGroups: Array<{ group: string; level: EffectiveAccessLevel }> = [];
  for (const grp of selectedGroups) {
    const lvl = resolveGroupLevelOnShare(share, grp);
    if (lvl !== 'none') {
      inheritedGroups.push({ group: grp, level: lvl });
    }
  }

  const isPublicOpen = share.guestOk || share.validUsers.length === 0;
  const publicLevel: EffectiveAccessLevel = isPublicOpen
    ? share.readOnly
      ? 'read'
      : 'write'
    : 'none';

  if (!share.enabled) {
    return {
      effectiveLevel: 'none',
      directLevel,
      inheritedGroups,
      isPublicOpen,
      publicLevel,
      disabled: true,
      sources: ['Compartilhamento desabilitado'],
    };
  }

  let best: EffectiveAccessLevel = directLevel;
  const sources: string[] = [];

  if (directLevel !== 'none') {
    sources.push(`Direto (${LEVEL_LABEL[directLevel]})`);
  }

  for (const item of inheritedGroups) {
    sources.push(`Via @${item.group} (${LEVEL_LABEL[item.level]})`);
    if (LEVEL_RANK[item.level] > LEVEL_RANK[best]) {
      best = item.level;
    }
  }

  if (isPublicOpen && publicLevel !== 'none') {
    sources.push(`Pasta aberta (${LEVEL_LABEL[publicLevel]})`);
    if (LEVEL_RANK[publicLevel] > LEVEL_RANK[best]) {
      best = publicLevel;
    }
  }

  return {
    effectiveLevel: best,
    directLevel,
    inheritedGroups,
    isPublicOpen,
    publicLevel,
    disabled: false,
    sources,
  };
}

export interface WizardCreatedPayload {
  user: SambaUserAccount;
  username: string;
  tempPassword: string;
  webAccess: boolean;
  mustChangePassword: boolean;
  createdShareName?: string;
  accessibleShares: string[];
  accessibleSharesCount: number;
  warning?: string;
}

export function CreateSambaUserWizardModal({
  token,
  existingUsers,
  groups,
  shares,
  shareRootPath,
  canWriteShares,
  onClose,
  onCreated,
}: {
  token: string;
  existingUsers: SambaUserAccount[];
  groups: SambaGroup[];
  shares: SambaShare[];
  shareRootPath: string;
  canWriteShares: boolean;
  onClose: () => void;
  onCreated: (summary: WizardCreatedPayload) => Promise<void> | void;
}) {
  const [step, setStep] = useState<number>(1);
  const [maxStepReached, setMaxStepReached] = useState<number>(1);
  const [stepError, setStepError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Step 1: Identity, credentials, web access
  const [fullName, setFullName] = useState('');
  const [username, setUsername] = useState('');
  const [usernameTouched, setUsernameTouched] = useState(false);
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [enableWebAccess, setEnableWebAccess] = useState(true);

  // Step 2: Password policy & POSIX groups
  const [passwordMaxAgeDays, setPasswordMaxAgeDays] = useState(30);
  const [mustChangePassword, setMustChangePassword] = useState(true);
  const [selectedGroups, setSelectedGroups] = useState<string[]>(
    groups[0]?.name ? [groups[0].name] : []
  );

  // Step 3: Optional personal Samba share
  const [createPersonalShare, setCreatePersonalShare] = useState(false);
  const [personalShareName, setPersonalShareName] = useState('');
  const [personalShareNameTouched, setPersonalShareNameTouched] = useState(false);
  const [personalFolderName, setPersonalFolderName] = useState('');
  const [personalFolderTouched, setPersonalFolderTouched] = useState(false);
  const [personalShareComment, setPersonalShareComment] = useState('');
  const [personalCommentTouched, setPersonalCommentTouched] = useState(false);
  const [personalShareReadOnly, setPersonalShareReadOnly] = useState(false);
  const [personalShareBrowseable, setPersonalShareBrowseable] = useState(true);
  const [personalIncludeGroups, setPersonalIncludeGroups] = useState(false);

  // Step 4: Existing shares access
  const [shareAccess, setShareAccess] = useState<Record<string, SimpleShareAccess>>(() => {
    const init: Record<string, SimpleShareAccess> = {};
    for (const s of shares) {
      init[s.id] = 'none';
    }
    return init;
  });
  const [shareSearch, setShareSearch] = useState('');

  const bodyRef = useRef<HTMLDivElement>(null);

  const normalizedUsername = username.trim().toLowerCase();

  const existingUsernameSet = useMemo(
    () => new Set(existingUsers.map((u) => u.username.toLowerCase())),
    [existingUsers]
  );

  const existingShareNamesSet = useMemo(
    () => new Set(shares.map((s) => s.name.toLowerCase())),
    [shares]
  );

  // Sync suggested personal share fields automatically until manually edited
  const syncPersonalShareDefaults = (nextUser: string, nextFullName: string) => {
    const cleanUser = nextUser.trim().toLowerCase();
    if (!personalShareNameTouched) {
      setPersonalShareName(cleanUser);
    }
    if (!personalFolderTouched) {
      setPersonalFolderName(cleanUser);
    }
    if (!personalCommentTouched) {
      setPersonalShareComment(nextFullName.trim() ? `Pasta pessoal de ${nextFullName.trim()}` : '');
    }
  };

  // Precompute which shares each group already grants access to (for Step 2 helper hints)
  const groupShareHints = useMemo(() => {
    const map: Record<string, Array<{ shareName: string; level: EffectiveAccessLevel }>> = {};
    for (const g of groups) {
      const list: Array<{ shareName: string; level: EffectiveAccessLevel }> = [];
      for (const s of shares) {
        if (!s.enabled) continue;
        const lvl = resolveGroupLevelOnShare(s, g.name);
        if (lvl !== 'none') {
          list.push({ shareName: s.name, level: lvl });
        }
      }
      map[g.name] = list;
    }
    return map;
  }, [groups, shares]);

  // Effective access summary for every existing share
  const existingShareSummaries = useMemo(() => {
    return shares.map((share) => ({
      share,
      summary: computeEffectiveShareAccess(
        share,
        selectedGroups,
        shareAccess[share.id] ?? 'none'
      ),
    }));
  }, [shares, selectedGroups, shareAccess]);

  const filteredExistingShares = useMemo(() => {
    const q = shareSearch.trim().toLowerCase();
    if (!q) return existingShareSummaries;
    return existingShareSummaries.filter(
      ({ share }) =>
        share.name.toLowerCase().includes(q) ||
        share.comment.toLowerCase().includes(q) ||
        share.path.toLowerCase().includes(q)
    );
  }, [existingShareSummaries, shareSearch]);

  const accessibleExistingShares = useMemo(
    () => existingShareSummaries.filter(({ summary }) => summary.effectiveLevel !== 'none'),
    [existingShareSummaries]
  );

  const directSelectionCount = useMemo(
    () => Object.values(shareAccess).filter((lvl) => lvl !== 'none').length,
    [shareAccess]
  );

  const showError = (msg: string) => {
    setStepError(msg);
    bodyRef.current?.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const validateStep = (targetStep: number): boolean => {
    setStepError(null);

    if (targetStep === 1) {
      if (!fullName.trim()) {
        showError('Informe o nome completo do usuário.');
        return false;
      }
      if (!UNIX_NAME_RE.test(normalizedUsername)) {
        showError(
          'Login inválido. Comece com letra minúscula ou "_" e use apenas letras minúsculas, números, ".", "_" ou "-" (2 a 32 caracteres).'
        );
        return false;
      }
      if (existingUsernameSet.has(normalizedUsername)) {
        showError(`O login "${normalizedUsername}" já está cadastrado. Escolha outro nome de usuário.`);
        return false;
      }
      if (!isStrongPassword(password, normalizedUsername)) {
        showError(
          'A senha precisa cumprir todos os requisitos de senha forte (mínimo 8 caracteres, maiúscula, minúscula, número e símbolo, sem espaços e sem conter o login).'
        );
        return false;
      }
      if (password !== confirmPassword) {
        showError('A confirmação de senha não confere com a senha digitada.');
        return false;
      }
      return true;
    }

    if (targetStep === 2) {
      if (passwordMaxAgeDays < 0 || passwordMaxAgeDays > 3650) {
        showError('A validade da senha deve estar entre 0 e 3650 dias.');
        return false;
      }
      return true;
    }

    if (targetStep === 3) {
      if (createPersonalShare) {
        if (!canWriteShares) {
          showError('Seu perfil não possui permissão para criar novos compartilhamentos.');
          return false;
        }
        const trimmedShare = personalShareName.trim();
        const nameErr = validateClientShareName(trimmedShare);
        if (nameErr) {
          showError(`Nome do compartilhamento inválido: ${nameErr}`);
          return false;
        }
        if (existingShareNamesSet.has(trimmedShare.toLowerCase())) {
          showError(
            `Já existe um compartilhamento chamado "[${trimmedShare}]". Escolha outro nome ou desative a criação de pasta própria.`
          );
          return false;
        }
        const folderTrimmed = (personalFolderName.trim() || trimmedShare).replace(/^\/+/, '');
        if (!folderTrimmed || folderTrimmed.includes('..')) {
          showError('Informe um nome válido de subpasta no servidor (sem "..").');
          return false;
        }
      }
      return true;
    }

    return true;
  };

  const goToStep = (nextStep: number) => {
    if (nextStep === step) return;
    if (nextStep < step) {
      setStepError(null);
      setStep(nextStep);
      bodyRef.current?.scrollTo({ top: 0 });
      return;
    }
    // Validate every intermediate step before jumping forward
    for (let s = step; s < nextStep; s += 1) {
      if (!validateStep(s)) return;
    }
    setStep(nextStep);
    setMaxStepReached((prev) => Math.max(prev, nextStep));
    bodyRef.current?.scrollTo({ top: 0 });
  };

  const handleNext = () => {
    if (!validateStep(step)) return;
    const next = Math.min(5, step + 1);
    setStep(next);
    setMaxStepReached((prev) => Math.max(prev, next));
    bodyRef.current?.scrollTo({ top: 0 });
  };

  const handleBack = () => {
    setStepError(null);
    setStep((prev) => Math.max(1, prev - 1));
    bodyRef.current?.scrollTo({ top: 0 });
  };

  const handleFinish = async () => {
    if (submitting) return;
    for (let s = 1; s <= 3; s += 1) {
      if (!validateStep(s)) {
        setStep(s);
        return;
      }
    }

    setSubmitting(true);
    setStepError(null);
    try {
      const cleanShareName = personalShareName.trim();
      const cleanFolderName = (personalFolderName.trim() || cleanShareName).replace(/^\/+/, '');

      const res = await apiRequest<{
        user: SambaUserAccount;
        webAccountLinked: boolean;
        loginUsername?: string;
        createdShare?: SambaShare | null;
        warning?: string;
      }>('/api/samba/users', {
        method: 'POST',
        token,
        body: {
          username: normalizedUsername,
          fullName: fullName.trim(),
          password,
          primaryGroup: selectedGroups[0] || '',
          groups: selectedGroups,
          passwordMaxAgeDays,
          mustChangePassword,
          enableWebAccess,
          shareAccess,
          personalShare: createPersonalShare
            ? {
                enabled: true,
                name: cleanShareName,
                folderName: cleanFolderName,
                comment: personalShareComment.trim() || `Pasta pessoal de ${fullName.trim()}`,
                readOnly: personalShareReadOnly,
                browseable: personalShareBrowseable,
                includeSelectedGroups: personalIncludeGroups && selectedGroups.length > 0,
              }
            : { enabled: false },
        },
      });

      const savedLogin = res.loginUsername || res.user?.username || normalizedUsername;
      const accessibleShareNames = [
        ...accessibleExistingShares.map(({ share }) => share.name),
        ...(res.createdShare ? [res.createdShare.name] : []),
      ];

      await onCreated({
        user: res.user,
        username: savedLogin,
        tempPassword: password,
        webAccess: Boolean(res.webAccountLinked),
        mustChangePassword,
        createdShareName: res.createdShare?.name,
        accessibleShares: accessibleShareNames,
        accessibleSharesCount: accessibleShareNames.length,
        warning: res.warning,
      });
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Erro ao criar usuário.');
    } finally {
      setSubmitting(false);
    }
  };

  const currentStepMeta = WIZARD_STEPS[step - 1];
  const resolvedFolderPreview = `${shareRootPath.replace(/\/+$/, '')}/${
    (personalFolderName.trim() || personalShareName.trim() || normalizedUsername || 'usuario').replace(
      /^\/+/,
      ''
    )
  }`;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="wizard-new-user-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-3 sm:p-4 overflow-y-auto"
    >
      <div className="w-full max-w-2xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl my-4 flex flex-col max-h-[92vh]">
        {/* Header */}
        <div className="flex items-start justify-between gap-4 px-6 py-4 border-b border-slate-200 dark:border-slate-800 shrink-0">
          <div>
            <div className="flex items-center gap-2">
              <span className="inline-flex items-center justify-center h-6 w-6 rounded-md bg-sky-700 text-white text-xs font-semibold tabular-nums">
                {step}
              </span>
              <h3
                id="wizard-new-user-title"
                className="text-base font-semibold text-slate-900 dark:text-white"
              >
                Assistente de Novo Usuário — {currentStepMeta.title}
              </h3>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Passo {step} de {WIZARD_STEPS.length} · Configure credenciais, grupos, pasta dedicada e
              permissões nos compartilhamentos.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={submitting}
            aria-label="Fechar assistente"
            className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 p-1"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Stepper Progress Bar */}
        <div className="px-6 py-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 shrink-0 overflow-x-auto">
          <ol className="flex items-center justify-between gap-2 min-w-[520px]">
            {WIZARD_STEPS.map((s, idx) => {
              const Icon = s.icon;
              const isActive = step === s.id;
              const isCompleted = step > s.id;
              const isReachable = s.id <= maxStepReached || s.id === step + 1;
              return (
                <React.Fragment key={s.id}>
                  <li className="flex-1 min-w-0">
                    <button
                      type="button"
                      disabled={submitting || !isReachable}
                      onClick={() => goToStep(s.id)}
                      className={`w-full flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-left transition-colors ${
                        isActive
                          ? 'bg-sky-700 text-white shadow-xs'
                          : isCompleted
                            ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300 hover:bg-emerald-100/80 dark:hover:bg-emerald-950/70'
                            : 'text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 disabled:opacity-50 disabled:hover:bg-transparent'
                      }`}
                    >
                      <span
                        className={`flex h-5 w-5 items-center justify-center rounded-full text-[11px] font-semibold shrink-0 ${
                          isActive
                            ? 'bg-white/20 text-white'
                            : isCompleted
                              ? 'bg-emerald-600 text-white'
                              : 'bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        {isCompleted ? <Check className="h-3 w-3" /> : <Icon className="h-3 w-3" />}
                      </span>
                      <span className="text-[11px] font-medium truncate">{s.shortLabel}</span>
                    </button>
                  </li>
                  {idx < WIZARD_STEPS.length - 1 && (
                    <div
                      aria-hidden="true"
                      className={`h-px w-3 shrink-0 ${
                        step > s.id
                          ? 'bg-emerald-400 dark:bg-emerald-700'
                          : 'bg-slate-200 dark:bg-slate-800'
                      }`}
                    />
                  )}
                </React.Fragment>
              );
            })}
          </ol>
        </div>

        {/* Scrollable Step Content */}
        <div ref={bodyRef} className="p-6 space-y-5 overflow-y-auto flex-1">
          {stepError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/50 px-3.5 py-2.5 text-xs text-red-700 dark:text-red-300"
            >
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{stepError}</span>
            </div>
          )}

          {/* STEP 1: Identity, Password & Web Access */}
          {step === 1 && (
            <div className="space-y-5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Nome completo
                  </label>
                  <input
                    type="text"
                    name="wizard_samba_fullname"
                    autoComplete="off"
                    autoFocus
                    value={fullName}
                    onChange={(e) => {
                      const val = e.target.value;
                      setFullName(val);
                      if (!usernameTouched) {
                        const suggested = suggestUsername(val);
                        setUsername(suggested);
                        syncPersonalShareDefaults(suggested, val);
                      } else {
                        syncPersonalShareDefaults(username, val);
                      }
                    }}
                    placeholder="ex.: Maria Oliveira"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Usuário (login Linux/Samba)
                  </label>
                  <input
                    type="text"
                    name="wizard_samba_login"
                    autoComplete="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    value={username}
                    onChange={(e) => {
                      const cleaned = e.target.value.replace(/\s+/g, '.').toLowerCase();
                      setUsernameTouched(true);
                      setUsername(cleaned);
                      syncPersonalShareDefaults(cleaned, fullName);
                    }}
                    placeholder="ex.: maria.oliveira"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                  {normalizedUsername && existingUsernameSet.has(normalizedUsername) ? (
                    <p className="mt-1 text-[11px] text-red-600 dark:text-red-400">
                      Este login já existe no servidor.
                    </p>
                  ) : normalizedUsername ? (
                    <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                      Login exato para SMB e Web:{' '}
                      <span className="font-mono font-medium text-slate-700 dark:text-slate-300">
                        {normalizedUsername}
                      </span>
                    </p>
                  ) : null}
                </div>
              </div>

              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Senha inicial forte (mín. 8 caracteres)
                  </label>
                  <button
                    type="button"
                    onClick={() => {
                      const generated = generateStrongPassword(12, normalizedUsername);
                      setPassword(generated);
                      setConfirmPassword(generated);
                      setShowPassword(true);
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
                      type={showPassword ? 'text' : 'password'}
                      name="wizard_samba_password"
                      autoComplete="new-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Digite uma senha forte"
                      className="block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 pr-10 text-sm"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? 'Ocultar senha' : 'Mostrar senha'}
                      className="absolute inset-y-0 right-0 flex items-center px-2.5 text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200"
                    >
                      {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>

                  <div>
                    <input
                      type={showPassword ? 'text' : 'password'}
                      name="wizard_samba_confirm_password"
                      autoComplete="new-password"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Confirmar senha"
                      className="block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                    />
                  </div>
                </div>

                <PasswordStrengthChecklist password={password} username={normalizedUsername} />
              </div>

              <label className="flex items-start gap-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-3.5 cursor-pointer hover:border-sky-400/60 transition-colors">
                <input
                  type="checkbox"
                  checked={enableWebAccess}
                  onChange={(e) => setEnableWebAccess(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-700"
                />
                <span className="text-xs">
                  <span className="font-semibold text-slate-900 dark:text-white flex items-center gap-1.5">
                    <Globe className="h-3.5 w-3.5 text-sky-700 dark:text-sky-400" />
                    Permitir acesso também pelo navegador (Arquivos Web)
                  </span>
                  <span className="block mt-0.5 text-slate-500 dark:text-slate-400">
                    Além de mapear as pastas na rede local (SMB no Windows/macOS/Linux), o usuário
                    poderá entrar no painel Web para baixar e enviar arquivos nas pastas autorizadas.
                  </span>
                </span>
              </label>
            </div>
          )}

          {/* STEP 2: Password Policy & POSIX Groups */}
          {step === 2 && (
            <div className="space-y-6">
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 space-y-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h4 className="text-xs font-semibold text-slate-900 dark:text-white">
                      Política de expiração da senha
                    </h4>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                      Define em quantos dias o usuário precisará renovar a senha (0 = sem expiração).
                    </p>
                  </div>
                  <span className="text-xs font-mono font-medium text-sky-700 dark:text-sky-400">
                    {passwordMaxAgeDays === 0 ? 'Sem expiração' : `${passwordMaxAgeDays} dias`}
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <input
                    id="wizard-password-max-age"
                    type="number"
                    min={0}
                    max={3650}
                    value={passwordMaxAgeDays}
                    onChange={(e) => {
                      const val = Number.parseInt(e.target.value, 10);
                      setPasswordMaxAgeDays(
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
                        onClick={() => setPasswordMaxAgeDays(preset.days)}
                        className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                          passwordMaxAgeDays === preset.days
                            ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/60 text-sky-700 dark:text-sky-300'
                            : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800'
                        }`}
                      >
                        {preset.label}
                      </button>
                    ))}
                  </div>
                </div>

                <label className="flex items-start gap-2.5 pt-2 border-t border-slate-100 dark:border-slate-800/80 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={mustChangePassword}
                    onChange={(e) => setMustChangePassword(e.target.checked)}
                    className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-700"
                  />
                  <span className="text-xs">
                    <span className="font-medium text-slate-900 dark:text-white block">
                      Exigir troca da senha no primeiro acesso
                    </span>
                    <span className="text-slate-500 dark:text-slate-400">
                      Recomendado: ao entrar pela primeira vez, o usuário definirá sua própria senha
                      pessoal.
                    </span>
                  </span>
                </label>
              </div>

              <div className="space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <h4 className="text-xs font-semibold text-slate-900 dark:text-white">
                      Grupos POSIX associados
                    </h4>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                      O usuário herda automaticamente as permissões de compartilhamentos atribuídas aos
                      grupos selecionados.
                    </p>
                  </div>
                  <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    {selectedGroups.length} selecionado(s)
                  </span>
                </div>

                {groups.length === 0 ? (
                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 text-xs text-slate-500 text-center">
                    Nenhum grupo POSIX cadastrado. O usuário será criado no grupo padrão{' '}
                    <span className="font-mono">@sambashare</span>.
                  </div>
                ) : (
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    {groups.map((g) => {
                      const checked = selectedGroups.includes(g.name);
                      const hints = groupShareHints[g.name] ?? [];
                      return (
                        <label
                          key={g.id}
                          className={`flex items-start gap-2.5 rounded-lg border p-3 cursor-pointer transition-colors ${
                            checked
                              ? 'border-sky-600 dark:border-sky-500 bg-sky-50/60 dark:bg-sky-950/30'
                              : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() =>
                              setSelectedGroups((prev) =>
                                prev.includes(g.name)
                                  ? prev.filter((item) => item !== g.name)
                                  : [...prev, g.name]
                              )
                            }
                            className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-700"
                          />
                          <span className="min-w-0 flex-1 text-xs">
                            <span className="font-mono font-semibold text-slate-900 dark:text-white block">
                              @{g.name}
                            </span>
                            {g.description && (
                              <span className="text-[11px] text-slate-500 dark:text-slate-400 block truncate">
                                {g.description}
                              </span>
                            )}
                            {hints.length > 0 && (
                              <span className="mt-1 block text-[11px] text-sky-700 dark:text-sky-400">
                                Libera:{' '}
                                {hints.map((h) => `[${h.shareName}]`).join(', ')}
                              </span>
                            )}
                          </span>
                        </label>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* STEP 3: Optional Dedicated Personal Samba Share */}
          {step === 3 && (
            <div className="space-y-5">
              <div>
                <h4 className="text-sm font-semibold text-slate-900 dark:text-white">
                  Deseja já criar um compartilhamento Samba dedicado para{' '}
                  <span className="font-mono text-sky-700 dark:text-sky-400">
                    {normalizedUsername || 'este usuário'}
                  </span>
                  ?
                </h4>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                  Você pode criar agora uma pasta exclusiva no servidor e já publicá-la no Samba, ou
                  pular esta etapa para conceder acesso apenas às pastas existentes.
                </p>
              </div>

              {!canWriteShares && (
                <div className="flex items-start gap-2 rounded-lg border border-amber-200 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/40 px-3.5 py-2.5 text-xs text-amber-800 dark:text-amber-300">
                  <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                  <span>
                    Seu perfil não tem permissão para criar compartilhamentos Samba (
                    <span className="font-mono">shares:write</span>). Continue para definir o acesso
                    aos compartilhamentos existentes.
                  </span>
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <button
                  type="button"
                  onClick={() => {
                    setCreatePersonalShare(false);
                    setStepError(null);
                  }}
                  className={`text-left rounded-xl border p-4 transition-colors ${
                    !createPersonalShare
                      ? 'border-sky-600 dark:border-sky-500 bg-sky-50/60 dark:bg-sky-950/30 ring-1 ring-sky-600/30'
                      : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-900 dark:text-white">
                      Não criar agora
                    </span>
                    <span
                      className={`h-4 w-4 rounded-full border flex items-center justify-center ${
                        !createPersonalShare
                          ? 'border-sky-700 bg-sky-700 text-white'
                          : 'border-slate-300 dark:border-slate-600'
                      }`}
                    >
                      {!createPersonalShare && <Check className="h-2.5 w-2.5" />}
                    </span>
                  </div>
                  <p className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                    O usuário usará apenas os compartilhamentos já cadastrados que você escolher no
                    próximo passo.
                  </p>
                </button>

                <button
                  type="button"
                  disabled={!canWriteShares}
                  onClick={() => {
                    if (!canWriteShares) return;
                    setCreatePersonalShare(true);
                    setStepError(null);
                    if (!personalShareName && normalizedUsername) {
                      setPersonalShareName(normalizedUsername);
                    }
                    if (!personalFolderName && normalizedUsername) {
                      setPersonalFolderName(normalizedUsername);
                    }
                    if (!personalShareComment && fullName.trim()) {
                      setPersonalShareComment(`Pasta pessoal de ${fullName.trim()}`);
                    }
                  }}
                  className={`text-left rounded-xl border p-4 transition-colors disabled:opacity-50 disabled:cursor-not-allowed ${
                    createPersonalShare
                      ? 'border-sky-600 dark:border-sky-500 bg-sky-50/60 dark:bg-sky-950/30 ring-1 ring-sky-600/30'
                      : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-900 dark:text-white inline-flex items-center gap-1.5">
                      <FolderPlus className="h-3.5 w-3.5 text-sky-700 dark:text-sky-400" />
                      Sim, criar compartilhamento próprio
                    </span>
                    <span
                      className={`h-4 w-4 rounded-full border flex items-center justify-center ${
                        createPersonalShare
                          ? 'border-sky-700 bg-sky-700 text-white'
                          : 'border-slate-300 dark:border-slate-600'
                      }`}
                    >
                      {createPersonalShare && <Check className="h-2.5 w-2.5" />}
                    </span>
                  </div>
                  <p className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                    Cria automaticamente o diretório físico no servidor e o compartilhamento SMB
                    exclusivo para este usuário.
                  </p>
                </button>
              </div>

              {createPersonalShare && (
                <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40 p-4 space-y-4">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                        Nome do compartilhamento SMB
                      </label>
                      <input
                        type="text"
                        value={personalShareName}
                        onChange={(e) => {
                          const val = e.target.value.replace(/\s+/g, '_');
                          setPersonalShareNameTouched(true);
                          setPersonalShareName(val);
                          if (!personalFolderTouched) {
                            setPersonalFolderName(val);
                          }
                        }}
                        placeholder="ex.: maria.oliveira"
                        className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                      />
                      {personalShareName.trim() &&
                      existingShareNamesSet.has(personalShareName.trim().toLowerCase()) ? (
                        <p className="mt-1 text-[11px] text-red-600 dark:text-red-400">
                          Já existe um compartilhamento com este nome.
                        </p>
                      ) : (
                        <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                          Aparecerá na rede como{' '}
                          <span className="font-mono">
                            [{personalShareName.trim() || normalizedUsername || 'pasta'}]
                          </span>
                        </p>
                      )}
                    </div>

                    <div>
                      <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                        Nome da subpasta no servidor
                      </label>
                      <input
                        type="text"
                        value={personalFolderName}
                        onChange={(e) => {
                          setPersonalFolderTouched(true);
                          setPersonalFolderName(e.target.value.replace(/^\/+/, ''));
                        }}
                        placeholder="ex.: maria.oliveira"
                        className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                      />
                      <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 truncate">
                        Caminho: <span className="font-mono">{resolvedFolderPreview}</span>
                      </p>
                    </div>
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Descrição / Comentário
                    </label>
                    <input
                      type="text"
                      value={personalShareComment}
                      onChange={(e) => {
                        setPersonalCommentTouched(true);
                        setPersonalShareComment(e.target.value);
                      }}
                      placeholder={`Pasta pessoal de ${fullName.trim() || 'usuário'}`}
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                    />
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                    <div>
                      <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
                        Permissão do usuário nesta pasta
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        Normalmente uma pasta pessoal usa leitura e escrita.
                      </div>
                    </div>
                    <div className="inline-flex items-center gap-1 rounded-lg bg-slate-200/70 dark:bg-slate-800 p-1">
                      <button
                        type="button"
                        onClick={() => setPersonalShareReadOnly(false)}
                        className={`px-3 py-1 text-xs font-medium rounded-md transition-colors ${
                          !personalShareReadOnly
                            ? 'bg-sky-700 text-white'
                            : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                        }`}
                      >
                        Leitura e Escrita
                      </button>
                      <button
                        type="button"
                        onClick={() => setPersonalShareReadOnly(true)}
                        className={`px-3 py-1 text-xs font-medium rounded-md transition-colors ${
                          personalShareReadOnly
                            ? 'bg-sky-700 text-white'
                            : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                        }`}
                      >
                        Somente Leitura
                      </button>
                    </div>
                  </div>

                  <div className="space-y-2.5 pt-2 border-t border-slate-200 dark:border-slate-800">
                    <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={personalShareBrowseable}
                        onChange={(e) => setPersonalShareBrowseable(e.target.checked)}
                        className="h-4 w-4 rounded border-slate-300 text-sky-700"
                      />
                      Visível na navegação de rede (browseable)
                    </label>

                    <label
                      className={`flex items-start gap-2 text-xs ${
                        selectedGroups.length > 0
                          ? 'text-slate-700 dark:text-slate-300 cursor-pointer'
                          : 'text-slate-400 cursor-not-allowed'
                      }`}
                    >
                      <input
                        type="checkbox"
                        disabled={selectedGroups.length === 0}
                        checked={personalIncludeGroups && selectedGroups.length > 0}
                        onChange={(e) => setPersonalIncludeGroups(e.target.checked)}
                        className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-700"
                      />
                      <span>
                        Liberar também para os grupos selecionados no Passo 2
                        {selectedGroups.length > 0 ? (
                          <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            {' '}
                            ({selectedGroups.map((g) => `@${g}`).join(', ')})
                          </span>
                        ) : (
                          <span className="text-[11px]"> (nenhum grupo selecionado)</span>
                        )}
                      </span>
                    </label>

                    {(!personalIncludeGroups || selectedGroups.length === 0) && (
                      <div className="flex items-center gap-1.5 text-[11px] text-emerald-700 dark:text-emerald-400 pt-0.5">
                        <Lock className="h-3.5 w-3.5 shrink-0" />
                        <span>
                          Pasta privada: apenas{' '}
                          <strong className="font-mono">{normalizedUsername}</strong> terá acesso
                          inicialmente.
                        </span>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* STEP 4: Existing Shares Access Check & Configuration */}
          {step === 4 && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <h4 className="text-sm font-semibold text-slate-900 dark:text-white">
                    Acesso aos compartilhamentos existentes
                  </h4>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Verifique quais pastas <span className="font-mono">{normalizedUsername}</span> já
                    herda via grupos ou pastas abertas e ajuste permissões individuais diretas.
                  </p>
                </div>
                <div className="rounded-lg border border-sky-200 dark:border-sky-900 bg-sky-50/70 dark:bg-sky-950/30 px-3 py-1.5 text-xs font-medium text-sky-800 dark:text-sky-300 shrink-0 tabular-nums">
                  Acesso efetivo: {accessibleExistingShares.length} de {shares.length}
                </div>
              </div>

              {shares.length >= 4 && (
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="relative flex-1 min-w-[200px]">
                    <Search className="h-3.5 w-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={shareSearch}
                      onChange={(e) => setShareSearch(e.target.value)}
                      placeholder="Filtrar compartilhamentos por nome ou descrição..."
                      className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 pl-8 pr-3 py-1.5 text-xs"
                    />
                  </div>
                  {directSelectionCount > 0 && (
                    <button
                      type="button"
                      onClick={() => {
                        const cleared: Record<string, SimpleShareAccess> = {};
                        for (const s of shares) cleared[s.id] = 'none';
                        setShareAccess(cleared);
                      }}
                      className="text-xs text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white underline"
                    >
                      Limpar permissões diretas ({directSelectionCount})
                    </button>
                  )}
                </div>
              )}

              <div className="rounded-xl border border-slate-200 dark:border-slate-800 divide-y divide-slate-100 dark:divide-slate-800/80 max-h-[340px] overflow-y-auto">
                {shares.length === 0 ? (
                  <div className="p-6 text-xs text-slate-500 text-center">
                    Ainda não existem compartilhamentos cadastrados no servidor.
                    {createPersonalShare && (
                      <span className="block mt-1 text-sky-700 dark:text-sky-400">
                        O novo compartilhamento <span className="font-mono">[{personalShareName}]</span>{' '}
                        configurado no Passo 3 será criado junto com este usuário.
                      </span>
                    )}
                  </div>
                ) : filteredExistingShares.length === 0 ? (
                  <div className="p-6 text-xs text-slate-500 text-center">
                    Nenhum compartilhamento encontrado para &ldquo;{shareSearch}&rdquo;.
                  </div>
                ) : (
                  filteredExistingShares.map(({ share, summary }) => {
                    const currentDirect = summary.directLevel;
                    return (
                      <div
                        key={share.id}
                        className={`px-4 py-3 space-y-2 ${
                          summary.disabled
                            ? 'bg-slate-50/70 dark:bg-slate-950/30 opacity-70'
                            : summary.effectiveLevel !== 'none'
                              ? 'bg-sky-50/30 dark:bg-sky-950/15'
                              : ''
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="font-mono text-xs font-semibold text-slate-900 dark:text-white">
                                [{share.name}]
                              </span>
                              {summary.disabled ? (
                                <span className="text-[11px] font-medium text-amber-700 dark:text-amber-400">
                                  · Desabilitado
                                </span>
                              ) : summary.effectiveLevel !== 'none' ? (
                                <span className="text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
                                  · Efetivo: {LEVEL_LABEL[summary.effectiveLevel]}
                                </span>
                              ) : (
                                <span className="text-[11px] text-slate-400">· Sem acesso</span>
                              )}
                            </div>
                            {share.comment && (
                              <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                                {share.comment}
                              </div>
                            )}
                          </div>

                          <div className="inline-flex items-center gap-0.5 rounded-md bg-slate-100 dark:bg-slate-800 p-0.5 shrink-0">
                            {(
                              [
                                ['none', 'Sem direto'],
                                ['read', 'Leitura'],
                                ['write', 'Leitura/Escrita'],
                              ] as const
                            ).map(([lvl, label]) => (
                              <button
                                key={lvl}
                                type="button"
                                disabled={summary.disabled}
                                onClick={() =>
                                  setShareAccess((prev) => ({ ...prev, [share.id]: lvl }))
                                }
                                className={`px-2 py-1 text-[11px] font-medium rounded transition-colors whitespace-nowrap disabled:opacity-50 ${
                                  currentDirect === lvl
                                    ? lvl === 'none'
                                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-2xs'
                                      : 'bg-sky-700 text-white'
                                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                                }`}
                              >
                                {label}
                              </button>
                            ))}
                          </div>
                        </div>

                        {/* Inherited / Open Share Explanation */}
                        {!summary.disabled &&
                          (summary.inheritedGroups.length > 0 || summary.isPublicOpen) && (
                            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-600 dark:text-slate-400">
                              {summary.inheritedGroups.map((ig) => (
                                <span
                                  key={ig.group}
                                  className="inline-flex items-center gap-1 text-sky-700 dark:text-sky-400"
                                >
                                  <CheckCircle2 className="h-3 w-3 shrink-0" />
                                  Herdado via <span className="font-mono">@{ig.group}</span> (
                                  {LEVEL_LABEL[ig.level]})
                                </span>
                              ))}
                              {summary.isPublicOpen && (
                                <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400">
                                  <Globe className="h-3 w-3 shrink-0" />
                                  Compartilhamento aberto/público ({LEVEL_LABEL[summary.publicLevel]})
                                </span>
                              )}
                            </div>
                          )}
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          )}

          {/* STEP 5: Final Review & Confirmation */}
          {step === 5 && (
            <div className="space-y-4">
              <div className="rounded-lg border border-sky-200 dark:border-sky-900/80 bg-sky-50/50 dark:bg-sky-950/25 px-4 py-3 text-xs text-slate-700 dark:text-slate-300">
                Revise todas as configurações abaixo antes de confirmar. Você pode clicar em{' '}
                <strong>Alterar</strong> em qualquer bloco para voltar e ajustar.
              </div>

              {/* Review Block 1: Identity & Access */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-900 dark:text-white">
                    1. Conta e Acesso
                  </span>
                  <button
                    type="button"
                    onClick={() => goToStep(1)}
                    className="text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline"
                  >
                    Alterar
                  </button>
                </div>
                <dl className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs pt-1">
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Nome completo</dt>
                    <dd className="font-medium text-slate-900 dark:text-white mt-0.5">
                      {fullName.trim()}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Login</dt>
                    <dd className="font-mono font-semibold text-slate-900 dark:text-white mt-0.5">
                      {normalizedUsername}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Tipo de acesso</dt>
                    <dd className="font-medium text-sky-700 dark:text-sky-400 mt-0.5">
                      {enableWebAccess ? 'Arquivos Web + Rede SMB' : 'Somente Rede SMB'}
                    </dd>
                  </div>
                </dl>
              </div>

              {/* Review Block 2: Security Policy & Groups */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-900 dark:text-white">
                    2. Política de Senha e Grupos POSIX
                  </span>
                  <button
                    type="button"
                    onClick={() => goToStep(2)}
                    className="text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline"
                  >
                    Alterar
                  </button>
                </div>
                <dl className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs pt-1">
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Validade da senha</dt>
                    <dd className="font-medium text-slate-900 dark:text-white mt-0.5">
                      {passwordMaxAgeDays === 0 ? 'Sem expiração' : `${passwordMaxAgeDays} dias`}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Troca no 1º acesso</dt>
                    <dd className="font-medium text-slate-900 dark:text-white mt-0.5">
                      {mustChangePassword ? 'Obrigatória' : 'Não exigida'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-slate-400">Grupos POSIX</dt>
                    <dd className="font-mono text-slate-900 dark:text-white mt-0.5">
                      {selectedGroups.length > 0
                        ? selectedGroups.map((g) => `@${g}`).join(', ')
                        : '@sambashare (padrão)'}
                    </dd>
                  </div>
                </dl>
              </div>

              {/* Review Block 3: Personal Samba Share */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-900 dark:text-white">
                    3. Novo Compartilhamento Samba Dedicado
                  </span>
                  <button
                    type="button"
                    onClick={() => goToStep(3)}
                    className="text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline"
                  >
                    Alterar
                  </button>
                </div>
                {createPersonalShare ? (
                  <div className="text-xs space-y-1 pt-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-semibold text-sky-800 dark:text-sky-300">
                        [{personalShareName.trim()}]
                      </span>
                      <span className="text-slate-500 dark:text-slate-400">→</span>
                      <span className="font-mono text-slate-700 dark:text-slate-300">
                        {resolvedFolderPreview}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-slate-400">
                      Permissão: <strong>{personalShareReadOnly ? 'Somente leitura' : 'Leitura e escrita'}</strong>
                      {' · '}
                      {personalShareBrowseable ? 'Visível na rede' : 'Oculto na rede'}
                      {' · '}
                      {personalIncludeGroups && selectedGroups.length > 0
                        ? `Acesso para ${normalizedUsername} e ${selectedGroups.map((g) => `@${g}`).join(', ')}`
                        : `Acesso exclusivo para ${normalizedUsername}`}
                    </div>
                  </div>
                ) : (
                  <p className="text-xs text-slate-500 dark:text-slate-400 pt-0.5">
                    Nenhum compartilhamento novo será criado.
                  </p>
                )}
              </div>

              {/* Review Block 4: Existing Shares Access */}
              <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-900 dark:text-white">
                    4. Acesso a Compartilhamentos Existentes ({accessibleExistingShares.length})
                  </span>
                  <button
                    type="button"
                    onClick={() => goToStep(4)}
                    className="text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline"
                  >
                    Alterar
                  </button>
                </div>
                {accessibleExistingShares.length === 0 ? (
                  <p className="text-xs text-slate-500 dark:text-slate-400 pt-0.5">
                    {createPersonalShare
                      ? 'Nenhum compartilhamento existente liberado (terá acesso apenas à nova pasta dedicada).'
                      : 'Atenção: este usuário não terá acesso a nenhuma pasta inicialmente. Você poderá liberar pastas depois.'}
                  </p>
                ) : (
                  <ul className="divide-y divide-slate-100 dark:divide-slate-800/80 pt-1">
                    {accessibleExistingShares.map(({ share, summary }) => (
                      <li
                        key={share.id}
                        className="py-1.5 flex flex-wrap items-center justify-between gap-2 text-xs"
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="font-mono font-semibold text-slate-900 dark:text-white">
                            [{share.name}]
                          </span>
                          <span className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                            {summary.sources.join(' · ')}
                          </span>
                        </div>
                        <span className="font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap">
                          {LEVEL_LABEL[summary.effectiveLevel]}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Footer Controls */}
        <div className="flex items-center justify-between gap-3 px-6 py-4 border-t border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30 shrink-0 rounded-b-xl">
          <div>
            {step > 1 ? (
              <button
                type="button"
                disabled={submitting}
                onClick={handleBack}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-60"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                Voltar
              </button>
            ) : (
              <button
                type="button"
                disabled={submitting}
                onClick={onClose}
                className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
              >
                Cancelar
              </button>
            )}
          </div>

          <div className="flex items-center gap-2.5">
            {step > 1 && (
              <button
                type="button"
                disabled={submitting}
                onClick={onClose}
                className="rounded-lg px-3 py-2 text-xs font-medium text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
              >
                Cancelar
              </button>
            )}
            {step < 5 ? (
              <button
                type="button"
                onClick={handleNext}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-xs font-medium text-white"
              >
                Próximo passo
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            ) : (
              <button
                type="button"
                disabled={submitting}
                onClick={() => void handleFinish()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-xs font-medium text-white disabled:opacity-60"
              >
                <UserPlus className="h-3.5 w-3.5" />
                {submitting
                  ? 'Criando...'
                  : createPersonalShare
                    ? 'Criar usuário e compartilhamento'
                    : 'Confirmar e criar usuário'}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
