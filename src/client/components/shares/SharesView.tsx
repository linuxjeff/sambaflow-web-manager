import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Download,
  FolderOpen,
  Pencil,
  Plus,
  Search,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import type { SambaGlobalConfig, SambaShare } from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import { apiDownloadText, apiRequest } from '../../services/api';

type SimpleAccessMode = 'restricted' | 'authenticated' | 'public';
type PrincipalPerm = 'none' | 'read' | 'write';

interface ShareOptionsResponse {
  shareRootPath: string;
  folders: string[];
  users: { username: string; fullName: string; enabled: boolean }[];
  groups: { name: string; description: string }[];
}

type ShareExpiryMode = 'never' | '60' | '240' | '1440' | '10080' | '43200' | 'custom';

function toLocalDateTimeInput(iso?: string | null): string {
  const dt = iso ? new Date(iso) : new Date(Date.now() + 24 * 60 * 60 * 1000);
  if (Number.isNaN(dt.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
}

interface ShareFormState {
  id?: string;
  name: string;
  path: string;
  customPath: boolean;
  comment: string;
  accessMode: SimpleAccessMode;
  defaultReadOnly: boolean;
  principalPerms: Record<string, PrincipalPerm>;
  browseable: boolean;
  createMask: string;
  directoryMask: string;
  forceGroup: string;
  inheritAcls: boolean;
  vfsObjects: string[];
  enabled: boolean;
  expiryMode: ShareExpiryMode;
  customExpiresAt: string;
}

const EMPTY_FORM: ShareFormState = {
  name: '',
  path: '',
  customPath: false,
  comment: '',
  accessMode: 'restricted',
  defaultReadOnly: false,
  principalPerms: {},
  browseable: true,
  createMask: '0660',
  directoryMask: '0770',
  forceGroup: '',
  inheritAcls: true,
  vfsObjects: ['full_audit', 'acl_xattr'],
  enabled: true,
  expiryMode: 'never',
  customExpiresAt: '',
};

function slugifyShareName(name: string): string {
  return name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
}

function buildPrincipalMapFromShare(share: SambaShare): Record<string, PrincipalPerm> {
  const map: Record<string, PrincipalPerm> = {};
  for (const p of share.validUsers) {
    map[p] = share.readOnly ? 'read' : 'write';
  }
  for (const p of share.readList) {
    map[p] = 'read';
  }
  for (const p of [...share.writeList, ...share.adminUsers]) {
    map[p] = 'write';
  }
  return map;
}

export function SharesView({
  prefillPath,
  onClearPrefill,
  onOpenShareFiles,
}: {
  prefillPath?: string | null;
  onClearPrefill?: () => void;
  onOpenShareFiles?: (shareId: string) => void;
}) {
  const { token, hasPermission } = useAuth();
  const [subTab, setSubTab] = useState<'list' | 'global' | 'smbconf'>('list');
  const [shares, setShares] = useState<SambaShare[]>([]);
  const [options, setOptions] = useState<ShareOptionsResponse | null>(null);
  const [globalConfig, setGlobalConfig] = useState<SambaGlobalConfig | null>(null);
  const [smbConfText, setSmbConfText] = useState('');
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'enabled' | 'disabled'>('all');
  const [loading, setLoading] = useState(true);
  const [modalOpen, setModalOpen] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [form, setForm] = useState<ShareFormState>(EMPTY_FORM);
  const [saving, setSaving] = useState(false);
  const [validationOutput, setValidationOutput] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  const canWrite = hasPermission('shares:write');
  const canDelete = hasPermission('shares:delete');
  const canControl = hasPermission('service:control');
  const canExport = hasPermission('config:export');

  const loadShares = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    try {
      const [data, conf, opts] = await Promise.all([
        apiRequest<{ globalConfig: SambaGlobalConfig; shares: SambaShare[] }>('/api/shares', {
          token,
        }),
        apiRequest<{ content: string }>('/api/shares/smb-conf', { token }),
        apiRequest<ShareOptionsResponse>('/api/shares/options', { token }),
      ]);
      setShares(data.shares);
      setGlobalConfig(data.globalConfig);
      setSmbConfText(conf.content);
      setOptions(opts);
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao carregar compartilhamentos.',
      });
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void loadShares();
  }, [loadShares]);

  useEffect(() => {
    if (prefillPath && canWrite) {
      const folderName = prefillPath.split('/').filter(Boolean).pop() || '';
      setForm({
        ...EMPTY_FORM,
        name: slugifyShareName(folderName),
        path: prefillPath,
        customPath: true,
      });
      setShowAdvanced(false);
      setModalOpen(true);
      onClearPrefill?.();
    }
  }, [prefillPath, canWrite, onClearPrefill]);

  const openCreate = () => {
    setForm({
      ...EMPTY_FORM,
      principalPerms: options?.groups.some((g) => g.name === 'colaboradores')
        ? { '@colaboradores': 'write' }
        : {},
    });
    setShowAdvanced(false);
    setModalOpen(true);
  };

  const openEdit = (share: SambaShare) => {
    const accessMode: SimpleAccessMode = share.guestOk
      ? 'public'
      : share.validUsers.length === 0 &&
          share.writeList.length === 0 &&
          share.readList.length === 0 &&
          share.adminUsers.length === 0
        ? 'authenticated'
        : 'restricted';

    setForm({
      id: share.id,
      name: share.name,
      path: share.path,
      customPath: true,
      comment: share.comment,
      accessMode,
      defaultReadOnly: share.readOnly,
      principalPerms: buildPrincipalMapFromShare(share),
      browseable: share.browseable,
      createMask: share.createMask,
      directoryMask: share.directoryMask,
      forceGroup: share.forceGroup,
      inheritAcls: share.inheritAcls,
      vfsObjects: share.vfsObjects,
      enabled: share.enabled,
      expiryMode: share.expiresAt ? 'custom' : 'never',
      customExpiresAt: share.expiresAt ? toLocalDateTimeInput(share.expiresAt) : '',
    });
    setShowAdvanced(false);
    setModalOpen(true);
  };

  const setPrincipalPerm = (principal: string, perm: PrincipalPerm) => {
    setForm((prev) => {
      const next = { ...prev.principalPerms };
      if (perm === 'none') {
        delete next[principal];
      } else {
        next[principal] = perm;
      }
      return { ...prev, principalPerms: next };
    });
  };

  const handleSaveShare = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token) return;
    setSaving(true);
    setNotice(null);

    const validUsers: string[] = [];
    const writeList: string[] = [];
    const readList: string[] = [];
    let readOnly = form.defaultReadOnly;
    let guestOk = false;

    if (form.accessMode === 'restricted') {
      const entries = Object.entries(form.principalPerms).filter(([, lvl]) => lvl !== 'none');
      for (const [principal, lvl] of entries) {
        validUsers.push(principal);
        if (lvl === 'write') writeList.push(principal);
        if (lvl === 'read') readList.push(principal);
      }
      // If all selected entries are read-only, set readOnly=true; otherwise readOnly=false (with explicit lists)
      readOnly = entries.length > 0 && writeList.length === 0;
      guestOk = false;
    } else if (form.accessMode === 'authenticated') {
      guestOk = false;
      readOnly = form.defaultReadOnly;
    } else {
      guestOk = true;
      readOnly = form.defaultReadOnly;
    }

    const effectivePath = form.customPath && form.path.trim()
      ? form.path.trim()
      : slugifyShareName(form.name) || form.name.trim();

    let expiresAt: string | null = null;
    if (form.expiryMode === 'custom') {
      const parsed = new Date(form.customExpiresAt);
      if (Number.isNaN(parsed.getTime())) {
        setNotice({ kind: 'err', text: 'Informe uma data e hora válida para a expiração.' });
        setSaving(false);
        return;
      }
      expiresAt = parsed.toISOString();
    } else if (form.expiryMode !== 'never') {
      expiresAt = new Date(Date.now() + Number(form.expiryMode) * 60_000).toISOString();
    }

    try {
      const payload = {
        name: form.name.trim(),
        path: effectivePath,
        comment: form.comment.trim(),
        browseable: form.browseable,
        readOnly,
        guestOk,
        validUsers,
        writeList,
        readList,
        adminUsers: [],
        createMask: form.createMask,
        directoryMask: form.directoryMask,
        forceGroup: form.forceGroup,
        inheritAcls: form.inheritAcls,
        vfsObjects: form.vfsObjects,
        enabled: form.enabled,
        expiresAt,
      };

      if (form.id) {
        await apiRequest(`/api/shares/${form.id}`, { method: 'PUT', token, body: payload });
        setNotice({ kind: 'ok', text: `Compartilhamento [${form.name}] atualizado.` });
      } else {
        await apiRequest('/api/shares', { method: 'POST', token, body: payload });
        setNotice({ kind: 'ok', text: `Compartilhamento [${form.name}] criado e pronto para uso.` });
      }

      setModalOpen(false);
      await loadShares();
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao salvar compartilhamento.',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteShare = async (share: SambaShare) => {
    if (!token) return;
    setNotice(null);
    try {
      await apiRequest(`/api/shares/${share.id}`, { method: 'DELETE', token });
      setNotice({ kind: 'ok', text: `Compartilhamento [${share.name}] removido de smb.conf.` });
      await loadShares();
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao remover compartilhamento.',
      });
    }
  };

  const handleSaveGlobal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || !globalConfig) return;
    setSaving(true);
    setNotice(null);
    try {
      await apiRequest('/api/shares/global', { method: 'PUT', token, body: globalConfig });
      setNotice({ kind: 'ok', text: 'Parâmetros [global] salvos em smb.conf.' });
      await loadShares();
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao atualizar configuração global.',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleValidateTestparm = async () => {
    if (!token) return;
    setSaving(true);
    setNotice(null);
    try {
      const res = await apiRequest<{ valid: boolean; output: string; configText: string }>(
        '/api/shares/validate',
        { method: 'POST', token }
      );
      setSmbConfText(res.configText);
      setValidationOutput(res.output);
      setNotice({
        kind: res.valid ? 'ok' : 'err',
        text: res.valid
          ? 'Validação testparm concluída sem erros.'
          : 'Foram encontrados problemas na sintaxe do smb.conf.',
      });
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Falha na validação testparm.',
      });
    } finally {
      setSaving(false);
    }
  };

  const filteredShares = shares.filter((s) => {
    if (statusFilter === 'enabled' && !s.enabled) return false;
    if (statusFilter === 'disabled' && s.enabled) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        s.name.toLowerCase().includes(q) ||
        s.path.toLowerCase().includes(q) ||
        s.comment.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const toggleVfs = (vfsName: string) => {
    setForm((prev) => ({
      ...prev,
      vfsObjects: prev.vfsObjects.includes(vfsName)
        ? prev.vfsObjects.filter((v) => v !== vfsName)
        : [...prev.vfsObjects, vfsName],
    }));
  };

  const selectedPrincipalsCount = Object.values(form.principalPerms).filter(
    (v) => v !== 'none'
  ).length;

  const autoFolderPreview = `${options?.shareRootPath || '/srv/samba'}/${
    slugifyShareName(form.name) || 'nome-da-pasta'
  }`;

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

      {/* Segmented control bar + action */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="inline-flex items-center gap-1 rounded-lg bg-slate-200/70 dark:bg-slate-800/80 p-1">
          {[
            { id: 'list' as const, label: `Compartilhamentos (${shares.length})` },
            { id: 'global' as const, label: 'Seção [global]' },
            { id: 'smbconf' as const, label: 'Arquivo smb.conf' },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setSubTab(tab.id)}
              className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                subTab === tab.id
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-2.5">
          {canControl && (
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleValidateTestparm()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              <Terminal className="h-3.5 w-3.5" />
              Validar testparm
            </button>
          )}
          {canWrite && (
            <button
              type="button"
              onClick={openCreate}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-xs font-medium text-white transition-colors whitespace-nowrap shrink-0"
            >
              <Plus className="h-3.5 w-3.5" />
              Novo compartilhamento
            </button>
          )}
        </div>
      </div>

      {subTab === 'list' && (
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
            <div className="relative flex-1 min-w-[220px] max-w-sm">
              <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filtrar por nome, diretório ou descrição..."
                className="w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 pl-9 pr-3 py-1.5 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-sky-600 focus:outline-none"
              />
            </div>

            <div className="inline-flex items-center gap-1 rounded-lg bg-slate-100 dark:bg-slate-800 p-1">
              {(
                [
                  ['all', 'Todos'],
                  ['enabled', 'Ativos'],
                  ['disabled', 'Desabilitados'],
                ] as const
              ).map(([val, label]) => (
                <button
                  key={val}
                  type="button"
                  onClick={() => setStatusFilter(val)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    statusFilter === val
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="px-5 py-3">Compartilhamento</th>
                  <th className="px-4 py-3">Pasta no Servidor</th>
                  <th className="px-4 py-3">Quem tem acesso</th>
                  <th className="px-4 py-3">Estado</th>
                  <th className="px-5 py-3 text-right">Ações</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {loading ? (
                  <tr>
                    <td colSpan={5} className="px-5 py-10 text-center text-sm text-slate-500">
                      Carregando compartilhamentos...
                    </td>
                  </tr>
                ) : filteredShares.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-5 py-10 text-center text-sm text-slate-500">
                      Nenhum compartilhamento encontrado com os filtros aplicados.
                    </td>
                  </tr>
                ) : (
                  filteredShares.map((share) => (
                    <tr
                      key={share.id}
                      className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      <td className="px-5 py-3.5">
                        <div className="font-mono text-sm font-semibold text-slate-900 dark:text-white">
                          [{share.name}]
                        </div>
                        {share.comment && (
                          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 max-w-xs truncate">
                            {share.comment}
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3.5 font-mono text-xs text-slate-700 dark:text-slate-300">
                        {share.path}
                      </td>
                      <td className="px-4 py-3.5 text-xs text-slate-600 dark:text-slate-400">
                        <div>
                          {share.guestOk
                            ? 'Público (sem senha)'
                            : share.validUsers.length > 0
                              ? share.validUsers.join(' · ')
                              : 'Todos os usuários autenticados'}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                          {share.readOnly ? 'Somente leitura' : 'Leitura e escrita'} ·{' '}
                          {share.browseable ? 'Visível na rede' : 'Oculto'}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 text-xs font-medium whitespace-nowrap">
                        <div className="space-y-0.5">
                          <span
                            className={
                              share.enabled
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : 'text-slate-500 dark:text-slate-400'
                            }
                          >
                            {share.enabled ? 'Ativo' : 'Desabilitado'}
                          </span>
                          {share.expiresAt && (
                            <div className="flex items-center gap-1 text-[11px] font-normal text-amber-700 dark:text-amber-400">
                              <Clock className="h-3 w-3 shrink-0" />
                              <span>
                                {Date.parse(share.expiresAt) <= Date.now()
                                  ? 'Expirado'
                                  : `Até ${new Date(share.expiresAt).toLocaleString('pt-BR', {
                                      dateStyle: 'short',
                                      timeStyle: 'short',
                                    })}`}
                              </span>
                            </div>
                          )}
                        </div>
                      </td>
                      <td className="px-5 py-3.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          {onOpenShareFiles && share.enabled && (
                            <button
                              type="button"
                              onClick={() => onOpenShareFiles(share.id)}
                              className="inline-flex items-center gap-1 rounded border border-sky-200 dark:border-sky-800 bg-sky-50/70 dark:bg-sky-950/40 px-2.5 py-1 text-xs font-medium text-sky-800 dark:text-sky-300 hover:bg-sky-100 dark:hover:bg-sky-900/50"
                            >
                              <FolderOpen className="h-3 w-3" />
                              Arquivos
                            </button>
                          )}
                          {canWrite && (
                            <button
                              type="button"
                              onClick={() => openEdit(share)}
                              className="inline-flex items-center gap-1 rounded border border-slate-200 dark:border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                            >
                              <Pencil className="h-3 w-3" />
                              Editar
                            </button>
                          )}
                          {canDelete && (
                            <button
                              type="button"
                              onClick={() => void handleDeleteShare(share)}
                              className="inline-flex items-center gap-1 rounded border border-red-200 dark:border-red-900/70 px-2.5 py-1 text-xs font-medium text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40"
                            >
                              <Trash2 className="h-3 w-3" />
                              Remover
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {subTab === 'global' && globalConfig && (
        <form
          onSubmit={handleSaveGlobal}
          className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-6 max-w-3xl"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Diretivas globais do daemon Samba ([global])
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Configurações de protocolo SMB3, grupo de trabalho e retenção de logs aplicadas ao servidor inteiro.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Workgroup / Domínio NetBIOS
              </label>
              <input
                type="text"
                disabled={!canWrite}
                value={globalConfig.workgroup}
                onChange={(e) =>
                  setGlobalConfig({ ...globalConfig, workgroup: e.target.value })
                }
                className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Server String
              </label>
              <input
                type="text"
                disabled={!canWrite}
                value={globalConfig.serverString}
                onChange={(e) =>
                  setGlobalConfig({ ...globalConfig, serverString: e.target.value })
                }
                className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Protocolo mínimo (server min protocol)
              </label>
              <select
                disabled={!canWrite}
                value={globalConfig.minProtocol}
                onChange={(e) =>
                  setGlobalConfig({ ...globalConfig, minProtocol: e.target.value })
                }
                className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
              >
                <option value="SMB2_10">SMB2_10 (Recomendado)</option>
                <option value="SMB3">SMB3</option>
                <option value="SMB3_02">SMB3_02</option>
                <option value="SMB3_11">SMB3_11 (Estrito)</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Protocolo máximo (server max protocol)
              </label>
              <select
                disabled={!canWrite}
                value={globalConfig.maxProtocol}
                onChange={(e) =>
                  setGlobalConfig({ ...globalConfig, maxProtocol: e.target.value })
                }
                className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
              >
                <option value="SMB3">SMB3</option>
                <option value="SMB3_02">SMB3_02</option>
                <option value="SMB3_11">SMB3_11</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Nível de log Samba (0–5)
              </label>
              <input
                type="number"
                min={0}
                max={5}
                disabled={!canWrite}
                value={globalConfig.logLevel}
                onChange={(e) =>
                  setGlobalConfig({ ...globalConfig, logLevel: Number(e.target.value) })
                }
                className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono tabular-nums"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Tamanho máximo por arquivo de log (KB)
              </label>
              <input
                type="number"
                min={100}
                max={100000}
                disabled={!canWrite}
                value={globalConfig.maxLogSize}
                onChange={(e) =>
                  setGlobalConfig({ ...globalConfig, maxLogSize: Number(e.target.value) })
                }
                className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono tabular-nums"
              />
            </div>
          </div>

          {canWrite && (
            <div className="pt-2 flex justify-end">
              <button
                type="submit"
                disabled={saving}
                className="rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-sm font-medium text-white disabled:opacity-60"
              >
                {saving ? 'Gravando...' : 'Salvar seção [global]'}
              </button>
            </div>
          )}
        </form>
      )}

      {subTab === 'smbconf' && (
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <div className="flex items-center justify-between gap-4 px-5 py-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Configuração gerada (smb.conf)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Gravado atomicamente com auditoria VFS full_audit para integração em tempo real
              </p>
            </div>
            {canExport && token && (
              <button
                type="button"
                onClick={() =>
                  void apiDownloadText('/api/config/smb-conf/download', token, 'smb.conf')
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <Download className="h-3.5 w-3.5" />
                Baixar smb.conf
              </button>
            )}
          </div>

          {validationOutput && (
            <div className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 px-5 py-3">
              <div className="text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                Saída do testparm -s
              </div>
              <pre className="font-mono text-xs text-emerald-700 dark:text-emerald-400 whitespace-pre-wrap">
                {validationOutput}
              </pre>
            </div>
          )}

          <pre className="p-5 font-mono text-xs leading-relaxed text-slate-800 dark:text-slate-200 overflow-x-auto max-h-[540px]">
            {smbConfText}
          </pre>
        </section>
      )}

      {/* Simplified Share Create / Edit Modal */}
      {modalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 overflow-y-auto"
        >
          <div className="w-full max-w-xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl my-8">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  {form.id ? `Editar pasta [${form.name}]` : 'Nova pasta compartilhada'}
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Defina o nome e escolha quem pode acessar — o diretório é criado automaticamente.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <form onSubmit={handleSaveShare} className="p-6 space-y-5 max-h-[80vh] overflow-y-auto">
              {/* Step 1: Name & Description */}
              <div className="space-y-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Nome do compartilhamento
                  </label>
                  <input
                    type="text"
                    required
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                    placeholder="ex.: projetos, comercial, rh"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                  {!form.customPath && (
                    <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 font-mono">
                      Pasta no servidor: {autoFolderPreview}
                    </p>
                  )}
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Descrição (opcional)
                  </label>
                  <input
                    type="text"
                    value={form.comment}
                    onChange={(e) => setForm({ ...form, comment: e.target.value })}
                    placeholder="ex.: Documentos e planilhas da equipe"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                  />
                </div>
              </div>

              {/* Step 2: Visual Access Control */}
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                    Quem pode acessar esta pasta?
                  </span>
                  {form.accessMode === 'restricted' && (
                    <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                      {selectedPrincipalsCount} selecionado(s)
                    </span>
                  )}
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  {(
                    [
                      ['restricted', 'Escolher pessoas/grupos', 'Acesso restrito'],
                      ['authenticated', 'Todos os usuários', 'Qualquer conta'],
                      ['public', 'Público na rede', 'Sem senha'],
                    ] as const
                  ).map(([mode, title, subtitle]) => (
                    <button
                      key={mode}
                      type="button"
                      onClick={() => setForm({ ...form, accessMode: mode })}
                      className={`text-left rounded-lg border px-3 py-2.5 transition-colors ${
                        form.accessMode === mode
                          ? 'border-sky-600 bg-sky-50/70 dark:bg-sky-950/50 text-sky-900 dark:text-sky-100'
                          : 'border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                      }`}
                    >
                      <div className="text-xs font-semibold">{title}</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        {subtitle}
                      </div>
                    </button>
                  ))}
                </div>

                {form.accessMode === 'restricted' ? (
                  <div className="rounded-lg border border-slate-200 dark:border-slate-800 divide-y divide-slate-100 dark:divide-slate-800/80 max-h-56 overflow-y-auto">
                    {options && options.groups.length === 0 && options.users.length === 0 ? (
                      <div className="p-4 text-xs text-slate-500 text-center">
                        Nenhum usuário ou grupo cadastrado ainda.
                      </div>
                    ) : (
                      <>
                        {options?.groups.map((g) => {
                          const key = `@${g.name}`;
                          const current = form.principalPerms[key] ?? 'none';
                          return (
                            <div
                              key={key}
                              className="flex items-center justify-between gap-3 px-3.5 py-2.5"
                            >
                              <div className="min-w-0">
                                <div className="text-xs font-medium text-slate-900 dark:text-white truncate">
                                  Grupo @{g.name}
                                </div>
                                <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                                  {g.description}
                                </div>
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
                                    onClick={() => setPrincipalPerm(key, lvl)}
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
                        })}

                        {options?.users.map((u) => {
                          const current = form.principalPerms[u.username] ?? 'none';
                          return (
                            <div
                              key={u.username}
                              className="flex items-center justify-between gap-3 px-3.5 py-2.5"
                            >
                              <div className="min-w-0">
                                <div className="text-xs font-medium text-slate-900 dark:text-white truncate">
                                  {u.fullName}
                                </div>
                                <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                                  {u.username}
                                </div>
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
                                    onClick={() => setPrincipalPerm(u.username, lvl)}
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
                        })}
                      </>
                    )}
                  </div>
                ) : (
                  <div className="flex items-center justify-between rounded-lg border border-slate-200 dark:border-slate-800 px-3.5 py-2.5">
                    <span className="text-xs text-slate-700 dark:text-slate-300">
                      Permissão padrão para quem acessar
                    </span>
                    <div className="inline-flex items-center gap-1 rounded-md bg-slate-100 dark:bg-slate-800 p-0.5">
                      <button
                        type="button"
                        onClick={() => setForm({ ...form, defaultReadOnly: false })}
                        className={`px-2.5 py-1 text-xs font-medium rounded ${
                          !form.defaultReadOnly
                            ? 'bg-sky-700 text-white'
                            : 'text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        Leitura e Escrita
                      </button>
                      <button
                        type="button"
                        onClick={() => setForm({ ...form, defaultReadOnly: true })}
                        className={`px-2.5 py-1 text-xs font-medium rounded ${
                          form.defaultReadOnly
                            ? 'bg-sky-700 text-white'
                            : 'text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        Somente Leitura
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* Step 3: Optional Timed Expiration (Samba & Web) */}
              <div className="space-y-2 border-t border-slate-200 dark:border-slate-800 pt-4">
                <label className="flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200">
                  <Clock className="h-3.5 w-3.5 text-slate-400" />
                  Validade do compartilhamento (Samba e Web)
                </label>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <select
                    value={form.expiryMode}
                    onChange={(e) => {
                      const nextMode = e.target.value as ShareExpiryMode;
                      setForm({
                        ...form,
                        expiryMode: nextMode,
                        customExpiresAt:
                          nextMode === 'custom' && !form.customExpiresAt
                            ? toLocalDateTimeInput()
                            : form.customExpiresAt,
                      });
                    }}
                    className="block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs text-slate-900 dark:text-slate-100"
                  >
                    <option value="never">Permanente (sem expiração)</option>
                    <option value="60">Expira em 1 hora</option>
                    <option value="240">Expira em 4 horas</option>
                    <option value="1440">Expira em 24 horas</option>
                    <option value="10080">Expira em 7 dias</option>
                    <option value="43200">Expira em 30 dias</option>
                    <option value="custom">Data e hora específica</option>
                  </select>

                  {form.expiryMode === 'custom' && (
                    <input
                      type="datetime-local"
                      required
                      value={form.customExpiresAt}
                      onChange={(e) => setForm({ ...form, customExpiresAt: e.target.value })}
                      className="block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-mono"
                    />
                  )}
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  Quando o prazo expirar, o compartilhamento é desativado automaticamente no Samba
                  (smb.conf) e na versão Web.
                </p>
              </div>

              {/* Collapsible Advanced Samba Options */}
              <div className="border-t border-slate-200 dark:border-slate-800 pt-3">
                <button
                  type="button"
                  onClick={() => setShowAdvanced((prev) => !prev)}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
                >
                  {showAdvanced ? (
                    <ChevronUp className="h-3.5 w-3.5" />
                  ) : (
                    <ChevronDown className="h-3.5 w-3.5" />
                  )}
                  Opções avançadas do Samba (pasta, máscaras POSIX e VFS)
                </button>

                {showAdvanced && (
                  <div className="mt-4 space-y-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 p-4">
                    <div className="space-y-2">
                      <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={form.customPath}
                          onChange={(e) => setForm({ ...form, customPath: e.target.checked })}
                          className="h-4 w-4 rounded border-slate-300 text-sky-700"
                        />
                        Usar uma pasta existente ou caminho personalizado
                      </label>

                      {form.customPath && (
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                          {options && options.folders.length > 0 && (
                            <div>
                              <label className="block text-[11px] text-slate-500 dark:text-slate-400">
                                Escolher pasta existente
                              </label>
                              <select
                                value=""
                                onChange={(e) => {
                                  if (e.target.value) {
                                    setForm({
                                      ...form,
                                      path: `${options.shareRootPath}/${e.target.value}`,
                                    });
                                  }
                                }}
                                className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-mono"
                              >
                                <option value="">Selecionar pasta...</option>
                                {options.folders.map((folder) => (
                                  <option key={folder} value={folder}>
                                    {options.shareRootPath}/{folder}
                                  </option>
                                ))}
                              </select>
                            </div>
                          )}
                          <div>
                            <label className="block text-[11px] text-slate-500 dark:text-slate-400">
                              Caminho Linux
                            </label>
                            <input
                              type="text"
                              value={form.path}
                              onChange={(e) => setForm({ ...form, path: e.target.value })}
                              placeholder={autoFolderPreview}
                              className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-mono"
                            />
                          </div>
                        </div>
                      )}
                    </div>

                    <div className="flex flex-wrap gap-4">
                      {(
                        [
                          ['enabled', 'Compartilhamento ativo'],
                          ['browseable', 'Visível na rede'],
                          ['inheritAcls', 'Herdar ACLs'],
                        ] as const
                      ).map(([field, label]) => (
                        <label
                          key={field}
                          className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer"
                        >
                          <input
                            type="checkbox"
                            checked={form[field]}
                            onChange={(e) => setForm({ ...form, [field]: e.target.checked })}
                            className="h-4 w-4 rounded border-slate-300 text-sky-700"
                          />
                          {label}
                        </label>
                      ))}
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                      <div>
                        <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                          create mask
                        </label>
                        <select
                          value={form.createMask}
                          onChange={(e) => setForm({ ...form, createMask: e.target.value })}
                          className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 text-xs font-mono"
                        >
                          <option value="0660">0660 (Equipe)</option>
                          <option value="0664">0664 (Leitura geral)</option>
                          <option value="0640">0640 (Restrito)</option>
                          <option value="0644">0644 (Padrão)</option>
                        </select>
                      </div>
                      <div>
                        <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                          directory mask
                        </label>
                        <select
                          value={form.directoryMask}
                          onChange={(e) => setForm({ ...form, directoryMask: e.target.value })}
                          className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 text-xs font-mono"
                        >
                          <option value="0770">0770 (Equipe)</option>
                          <option value="2770">2770 (Equipe + setgid)</option>
                          <option value="0775">0775 (Leitura geral)</option>
                          <option value="0750">0750 (Restrito)</option>
                        </select>
                      </div>
                      <div>
                        <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                          force group
                        </label>
                        <select
                          value={form.forceGroup}
                          onChange={(e) => setForm({ ...form, forceGroup: e.target.value })}
                          className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 text-xs font-mono"
                        >
                          <option value="">Nenhum (automático)</option>
                          {options?.groups.map((g) => (
                            <option key={g.name} value={g.name}>
                              {g.name}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>

                    <div>
                      <div className="text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1.5">
                        Módulos VFS Samba
                      </div>
                      <div className="flex flex-wrap gap-3">
                        {['full_audit', 'acl_xattr', 'recycle', 'shadow_copy2'].map((vfs) => (
                          <label
                            key={vfs}
                            className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-700 dark:text-slate-300 cursor-pointer"
                          >
                            <input
                              type="checkbox"
                              checked={form.vfsObjects.includes(vfs)}
                              onChange={() => toggleVfs(vfs)}
                              className="h-3.5 w-3.5 rounded border-slate-300 text-sky-700"
                            />
                            {vfs}
                          </label>
                        ))}
                      </div>
                    </div>
                  </div>
                )}
              </div>

              <div className="flex items-center justify-end gap-3 pt-4 border-t border-slate-200 dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-sm font-medium text-white disabled:opacity-60"
                >
                  {saving ? 'Salvando...' : form.id ? 'Salvar alterações' : 'Criar compartilhamento'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
