import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Download,
  Pencil,
  Plus,
  Search,
  Terminal,
  Trash2,
  X,
  AlertTriangle,
} from 'lucide-react';
import type { SambaGlobalConfig, SambaShare } from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import { apiDownloadText, apiRequest } from '../../services/api';

interface ShareFormState {
  id?: string;
  name: string;
  path: string;
  comment: string;
  browseable: boolean;
  readOnly: boolean;
  guestOk: boolean;
  validUsersText: string;
  writeListText: string;
  readListText: string;
  adminUsersText: string;
  createMask: string;
  directoryMask: string;
  forceGroup: string;
  inheritAcls: boolean;
  vfsObjects: string[];
  enabled: boolean;
}

const EMPTY_FORM: ShareFormState = {
  name: '',
  path: '',
  comment: '',
  browseable: true,
  readOnly: false,
  guestOk: false,
  validUsersText: '@colaboradores',
  writeListText: '@ti-infra',
  readListText: '',
  adminUsersText: '@ti-infra',
  createMask: '0660',
  directoryMask: '0770',
  forceGroup: '',
  inheritAcls: true,
  vfsObjects: ['full_audit', 'acl_xattr'],
  enabled: true,
};

function parseCsvList(input: string): string[] {
  return input
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function SharesView({
  prefillPath,
  onClearPrefill,
}: {
  prefillPath?: string | null;
  onClearPrefill?: () => void;
}) {
  const { token, hasPermission } = useAuth();
  const [subTab, setSubTab] = useState<'list' | 'global' | 'smbconf'>('list');
  const [shares, setShares] = useState<SambaShare[]>([]);
  const [globalConfig, setGlobalConfig] = useState<SambaGlobalConfig | null>(null);
  const [smbConfText, setSmbConfText] = useState('');
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'enabled' | 'disabled'>('all');
  const [loading, setLoading] = useState(true);
  const [modalOpen, setModalOpen] = useState(false);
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
      const [data, conf] = await Promise.all([
        apiRequest<{ globalConfig: SambaGlobalConfig; shares: SambaShare[] }>('/api/shares', {
          token,
        }),
        apiRequest<{ content: string }>('/api/shares/smb-conf', { token }),
      ]);
      setShares(data.shares);
      setGlobalConfig(data.globalConfig);
      setSmbConfText(conf.content);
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
        name: folderName.replace(/[^a-zA-Z0-9._-]/g, '-'),
        path: prefillPath,
      });
      setModalOpen(true);
      onClearPrefill?.();
    }
  }, [prefillPath, canWrite, onClearPrefill]);

  const openCreate = () => {
    setForm(EMPTY_FORM);
    setModalOpen(true);
  };

  const openEdit = (share: SambaShare) => {
    setForm({
      id: share.id,
      name: share.name,
      path: share.path,
      comment: share.comment,
      browseable: share.browseable,
      readOnly: share.readOnly,
      guestOk: share.guestOk,
      validUsersText: share.validUsers.join(', '),
      writeListText: share.writeList.join(', '),
      readListText: share.readList.join(', '),
      adminUsersText: share.adminUsers.join(', '),
      createMask: share.createMask,
      directoryMask: share.directoryMask,
      forceGroup: share.forceGroup,
      inheritAcls: share.inheritAcls,
      vfsObjects: share.vfsObjects,
      enabled: share.enabled,
    });
    setModalOpen(true);
  };

  const handleSaveShare = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token) return;
    setSaving(true);
    setNotice(null);
    try {
      const payload = {
        name: form.name,
        path: form.path || form.name,
        comment: form.comment,
        browseable: form.browseable,
        readOnly: form.readOnly,
        guestOk: form.guestOk,
        validUsers: parseCsvList(form.validUsersText),
        writeList: parseCsvList(form.writeListText),
        readList: parseCsvList(form.readListText),
        adminUsers: parseCsvList(form.adminUsersText),
        createMask: form.createMask,
        directoryMask: form.directoryMask,
        forceGroup: form.forceGroup,
        inheritAcls: form.inheritAcls,
        vfsObjects: form.vfsObjects,
        enabled: form.enabled,
      };

      if (form.id) {
        await apiRequest(`/api/shares/${form.id}`, { method: 'PUT', token, body: payload });
        setNotice({ kind: 'ok', text: `Compartilhamento [${form.name}] atualizado em smb.conf.` });
      } else {
        await apiRequest('/api/shares', { method: 'POST', token, body: payload });
        setNotice({ kind: 'ok', text: `Compartilhamento [${form.name}] criado com sucesso.` });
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
                  <th className="px-4 py-3">Caminho Linux</th>
                  <th className="px-4 py-3">Política de Acesso</th>
                  <th className="px-4 py-3">Máscaras</th>
                  <th className="px-4 py-3">Estado</th>
                  <th className="px-5 py-3 text-right">Ações</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {loading ? (
                  <tr>
                    <td colSpan={6} className="px-5 py-10 text-center text-sm text-slate-500">
                      Carregando compartilhamentos...
                    </td>
                  </tr>
                ) : filteredShares.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-5 py-10 text-center text-sm text-slate-500">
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
                          {share.readOnly ? 'Somente leitura' : 'Leitura e escrita'} ·{' '}
                          {share.browseable ? 'Visível' : 'Oculto'} ·{' '}
                          {share.guestOk ? 'Convidado permitido' : 'Autenticado'}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 truncate max-w-xs">
                          valid: {share.validUsers.length ? share.validUsers.join(', ') : 'qualquer autenticado'}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 font-mono text-xs text-slate-600 dark:text-slate-400 tabular-nums whitespace-nowrap">
                        {share.createMask} / {share.directoryMask}
                      </td>
                      <td className="px-4 py-3.5 text-xs font-medium whitespace-nowrap">
                        <span
                          className={
                            share.enabled
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : 'text-slate-500 dark:text-slate-400'
                          }
                        >
                          {share.enabled ? 'Ativo' : 'Desabilitado'}
                        </span>
                      </td>
                      <td className="px-5 py-3.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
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

      {/* Share Create/Edit Modal */}
      {modalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 overflow-y-auto"
        >
          <div className="w-full max-w-2xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl my-8">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                {form.id ? `Editar compartilhamento [${form.name}]` : 'Novo compartilhamento Samba'}
              </h3>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <form onSubmit={handleSaveShare} className="p-6 space-y-5 max-h-[78vh] overflow-y-auto">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Nome do compartilhamento
                  </label>
                  <input
                    type="text"
                    required
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                    placeholder="ex.: projetos"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Diretório (relativo à raiz Samba ou absoluto confinado)
                  </label>
                  <input
                    type="text"
                    required
                    value={form.path}
                    onChange={(e) => setForm({ ...form, path: e.target.value })}
                    placeholder="ex.: projetos ou /srv/samba/projetos"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Descrição (comment)
                </label>
                <input
                  type="text"
                  value={form.comment}
                  onChange={(e) => setForm({ ...form, comment: e.target.value })}
                  placeholder="Finalidade do compartilhamento"
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
                {(
                  [
                    ['enabled', 'Ativo'],
                    ['browseable', 'Visível na rede'],
                    ['readOnly', 'Somente leitura'],
                    ['guestOk', 'Permitir guest'],
                    ['inheritAcls', 'Herdar ACLs'],
                  ] as const
                ).map(([field, label]) => (
                  <label
                    key={field}
                    className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300 cursor-pointer"
                  >
                    <input
                      type="checkbox"
                      checked={form[field]}
                      onChange={(e) => setForm({ ...form, [field]: e.target.checked })}
                      className="h-4 w-4 rounded border-slate-300 text-sky-700 focus:ring-sky-600"
                    />
                    {label}
                  </label>
                ))}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    valid users (usuários e @grupos separados por vírgula)
                  </label>
                  <input
                    type="text"
                    value={form.validUsersText}
                    onChange={(e) => setForm({ ...form, validUsersText: e.target.value })}
                    placeholder="@colaboradores, rafael.mendes"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    write list
                  </label>
                  <input
                    type="text"
                    value={form.writeListText}
                    onChange={(e) => setForm({ ...form, writeListText: e.target.value })}
                    placeholder="@ti-infra, camila.souza"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    read list
                  </label>
                  <input
                    type="text"
                    value={form.readListText}
                    onChange={(e) => setForm({ ...form, readListText: e.target.value })}
                    placeholder="@colaboradores"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    admin users
                  </label>
                  <input
                    type="text"
                    value={form.adminUsersText}
                    onChange={(e) => setForm({ ...form, adminUsersText: e.target.value })}
                    placeholder="@ti-infra"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-mono"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    create mask
                  </label>
                  <input
                    type="text"
                    value={form.createMask}
                    onChange={(e) => setForm({ ...form, createMask: e.target.value })}
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono tabular-nums"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    directory mask
                  </label>
                  <input
                    type="text"
                    value={form.directoryMask}
                    onChange={(e) => setForm({ ...form, directoryMask: e.target.value })}
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono tabular-nums"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    force group
                  </label>
                  <input
                    type="text"
                    value={form.forceGroup}
                    onChange={(e) => setForm({ ...form, forceGroup: e.target.value })}
                    placeholder="ex.: colaboradores"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
              </div>

              <div>
                <div className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">
                  Módulos VFS Samba
                </div>
                <div className="flex flex-wrap gap-4">
                  {['full_audit', 'acl_xattr', 'recycle', 'shadow_copy2'].map((vfs) => (
                    <label
                      key={vfs}
                      className="inline-flex items-center gap-2 text-xs font-mono text-slate-700 dark:text-slate-300 cursor-pointer"
                    >
                      <input
                        type="checkbox"
                        checked={form.vfsObjects.includes(vfs)}
                        onChange={() => toggleVfs(vfs)}
                        className="h-4 w-4 rounded border-slate-300 text-sky-700"
                      />
                      {vfs}
                    </label>
                  ))}
                </div>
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
                  {saving ? 'Gravando...' : 'Salvar compartilhamento'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
