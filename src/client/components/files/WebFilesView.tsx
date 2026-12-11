import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ChevronRight,
  Clock,
  Download,
  Eye,
  File as FileIcon,
  FileText,
  Folder,
  FolderPlus,
  HardDrive,
  Image as ImageIcon,
  RefreshCw,
  Search,
  Share2,
  Trash2,
  Upload,
  Users,
  X,
} from 'lucide-react';
import type {
  DelegatedItemType,
  DelegatedShareGrant,
  WebFileEntry,
  WebShareSummary,
} from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import { apiDownloadText, apiRequest, apiUploadFile } from '../../services/api';
import { FilePreviewModal } from './FilePreviewModal';
import { ShareDelegationModal } from './ShareDelegationModal';

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, idx);
  return `${value >= 10 || idx === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

function formatExpirationLabel(expiresAt?: string | null): string {
  if (!expiresAt) return 'Sem expiração';
  const ts = Date.parse(expiresAt);
  if (!Number.isFinite(ts)) return 'Sem expiração';
  const diffMs = ts - Date.now();
  if (diffMs <= 0) return 'Expirado';
  const formatted = new Date(ts).toLocaleString('pt-BR', {
    dateStyle: 'short',
    timeStyle: 'short',
  });
  return `Até ${formatted}`;
}

interface ShareTargetState {
  shareId: string;
  shareName: string;
  itemType: DelegatedItemType;
  subPath: string;
  itemName: string;
}

export function WebFilesView({ initialShareId }: { initialShareId?: string | null }) {
  const { token } = useAuth();
  const [shares, setShares] = useState<WebShareSummary[]>([]);
  const [selectedShareId, setSelectedShareId] = useState<string>('');
  const [subPath, setSubPath] = useState('');
  const [entries, setEntries] = useState<WebFileEntry[]>([]);
  const [activeShare, setActiveShare] = useState<WebShareSummary | null>(null);
  const [search, setSearch] = useState('');
  const [loadingShares, setLoadingShares] = useState(true);
  const [loadingFiles, setLoadingFiles] = useState(false);
  const [draggingOver, setDraggingOver] = useState(false);

  // Preview modal state
  const [previewEntry, setPreviewEntry] = useState<WebFileEntry | null>(null);

  // Collaborator delegated sharing state
  const [myDelegations, setMyDelegations] = useState<DelegatedShareGrant[]>([]);
  const [showDelegationsPanel, setShowDelegationsPanel] = useState(false);
  const [shareTarget, setShareTarget] = useState<ShareTargetState | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);

  // Upload progress state
  const [uploadState, setUploadState] = useState<{
    fileName: string;
    index: number;
    total: number;
    percent: number;
  } | null>(null);

  // Inline create folder modal
  const [mkdirOpen, setMkdirOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [busyAction, setBusyAction] = useState(false);
  const [confirmDeletePath, setConfirmDeletePath] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const loadDelegations = useCallback(async () => {
    if (!token) return;
    try {
      const res = await apiRequest<{
        createdByMe: DelegatedShareGrant[];
        sharedWithMe: DelegatedShareGrant[];
      }>('/api/files/delegations', { token });
      setMyDelegations(res.createdByMe);
    } catch {
      // Non-fatal
    }
  }, [token]);

  const loadShares = useCallback(async () => {
    if (!token) return;
    setLoadingShares(true);
    try {
      const res = await apiRequest<{ shares: WebShareSummary[] }>('/api/files/shares', { token });
      setShares(res.shares);
      setSelectedShareId((prev) => {
        if (initialShareId && res.shares.some((s) => s.id === initialShareId)) {
          return initialShareId;
        }
        if (prev && res.shares.some((s) => s.id === prev)) return prev;
        return res.shares[0]?.id || '';
      });
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Não foi possível carregar os compartilhamentos.',
      });
    } finally {
      setLoadingShares(false);
    }
  }, [token, initialShareId]);

  const loadFiles = useCallback(
    async (shareId: string, nextSubPath: string) => {
      if (!token || !shareId) {
        setEntries([]);
        setActiveShare(null);
        return;
      }
      setLoadingFiles(true);
      setConfirmDeletePath(null);
      try {
        const params = new URLSearchParams({ shareId });
        if (nextSubPath) params.set('subPath', nextSubPath);
        const res = await apiRequest<{
          share: WebShareSummary;
          subPath: string;
          entries: WebFileEntry[];
        }>(`/api/files/list?${params.toString()}`, { token });
        setActiveShare(res.share);
        setSubPath(res.subPath);
        setEntries(res.entries);
      } catch (err) {
        setNotice({
          kind: 'err',
          text: err instanceof Error ? err.message : 'Erro ao listar arquivos da pasta.',
        });
      } finally {
        setLoadingFiles(false);
      }
    },
    [token]
  );

  useEffect(() => {
    void loadShares();
    void loadDelegations();
  }, [loadShares, loadDelegations]);

  useEffect(() => {
    if (selectedShareId) {
      setSubPath('');
      setSearch('');
      setPreviewEntry(null);
      void loadFiles(selectedShareId, '');
    }
  }, [selectedShareId, loadFiles]);

  const canWriteCurrent = activeShare?.access === 'write';
  const canDelegateCurrent = Boolean(activeShare?.canDelegate && !activeShare?.isDelegated);
  const canDelegateAny = shares.some((s) => s.canDelegate) || myDelegations.length > 0;

  const breadcrumbParts = useMemo(
    () => (subPath ? subPath.split('/').filter(Boolean) : []),
    [subPath]
  );

  const filteredEntries = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter((entry) => entry.name.toLowerCase().includes(q));
  }, [entries, search]);

  const previewableEntries = useMemo(
    () => filteredEntries.filter((e) => !e.isDirectory && Boolean(e.previewKind)),
    [filteredEntries]
  );

  const handleUploadFiles = async (fileList: FileList | File[]) => {
    if (!token || !selectedShareId || !canWriteCurrent) return;
    const files = Array.from(fileList);
    if (files.length === 0) return;

    setNotice(null);
    let uploadedCount = 0;

    try {
      for (let i = 0; i < files.length; i += 1) {
        const file = files[i];
        setUploadState({
          fileName: file.name,
          index: i + 1,
          total: files.length,
          percent: 0,
        });
        const params = new URLSearchParams({ shareId: selectedShareId });
        if (subPath) params.set('subPath', subPath);
        await apiUploadFile(
          `/api/files/upload?${params.toString()}`,
          token,
          file,
          (percent) => {
            setUploadState({
              fileName: file.name,
              index: i + 1,
              total: files.length,
              percent,
            });
          }
        );
        uploadedCount += 1;
      }

      setNotice({
        kind: 'ok',
        text:
          uploadedCount === 1
            ? `Arquivo "${files[0].name}" enviado com sucesso.`
            : `${uploadedCount} arquivos enviados com sucesso.`,
      });
      await loadFiles(selectedShareId, subPath);
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao enviar arquivo.',
      });
    } finally {
      setUploadState(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleDownload = async (entry: WebFileEntry) => {
    if (!token || !selectedShareId) return;
    setNotice(null);
    try {
      const params = new URLSearchParams({
        shareId: selectedShareId,
        filePath: entry.relativePath,
      });
      await apiDownloadText(`/api/files/download?${params.toString()}`, token, entry.name);
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Não foi possível baixar o arquivo.',
      });
    }
  };

  const handleCreateFolder = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || !selectedShareId || !newFolderName.trim()) return;
    setBusyAction(true);
    setNotice(null);
    try {
      await apiRequest('/api/files/mkdir', {
        method: 'POST',
        token,
        body: {
          shareId: selectedShareId,
          subPath,
          name: newFolderName.trim(),
        },
      });
      setMkdirOpen(false);
      setNewFolderName('');
      setNotice({ kind: 'ok', text: `Pasta "${newFolderName.trim()}" criada.` });
      await loadFiles(selectedShareId, subPath);
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao criar pasta.',
      });
    } finally {
      setBusyAction(false);
    }
  };

  const handleDeleteItem = async (entry: WebFileEntry) => {
    if (!token || !selectedShareId) return;
    setBusyAction(true);
    setNotice(null);
    try {
      const params = new URLSearchParams({
        shareId: selectedShareId,
        itemPath: entry.relativePath,
      });
      await apiRequest(`/api/files/item?${params.toString()}`, {
        method: 'DELETE',
        token,
      });
      setConfirmDeletePath(null);
      setNotice({ kind: 'ok', text: `"${entry.name}" removido com sucesso.` });
      await loadFiles(selectedShareId, subPath);
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao remover item.',
      });
    } finally {
      setBusyAction(false);
    }
  };

  const handleRevokeDelegation = async (grant: DelegatedShareGrant) => {
    if (!token) return;
    setRevokingId(grant.id);
    setNotice(null);
    try {
      await apiRequest(`/api/files/delegations/${grant.id}`, {
        method: 'DELETE',
        token,
      });
      setNotice({
        kind: 'ok',
        text: `Compartilhamento de "${grant.itemName}" para ${grant.targetUsername} revogado no Samba e na Web.`,
      });
      await Promise.all([loadDelegations(), loadShares()]);
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Não foi possível revogar o compartilhamento.',
      });
    } finally {
      setRevokingId(null);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDraggingOver(false);
    if (!canWriteCurrent || !e.dataTransfer.files?.length) return;
    void handleUploadFiles(e.dataTransfer.files);
  };

  const openShareCurrentFolder = () => {
    if (!activeShare || !canDelegateCurrent) return;
    setShareTarget({
      shareId: activeShare.id,
      shareName: activeShare.name,
      itemType: subPath ? 'folder' : 'share',
      subPath,
      itemName: subPath ? breadcrumbParts[breadcrumbParts.length - 1] || activeShare.name : activeShare.name,
    });
  };

  const openShareEntry = (entry: WebFileEntry) => {
    if (!activeShare || !canDelegateCurrent) return;
    setShareTarget({
      shareId: activeShare.id,
      shareName: activeShare.name,
      itemType: entry.isDirectory ? 'folder' : 'file',
      subPath: entry.relativePath,
      itemName: entry.name,
    });
  };

  if (loadingShares) {
    return (
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-10 text-center text-sm text-slate-500">
        Carregando seus compartilhamentos...
      </div>
    );
  }

  if (shares.length === 0) {
    return (
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-10 text-center space-y-2">
        <HardDrive className="h-8 w-8 text-slate-400 mx-auto" />
        <h2 className="text-base font-semibold text-slate-900 dark:text-white">
          Nenhum compartilhamento disponível
        </h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
          Sua conta ainda não tem acesso liberado a nenhum compartilhamento ativo. Solicite ao
          administrador ou a um colega para liberar acesso a uma pasta ou arquivo.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-5">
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

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left column: Authorized Shares (direct + delegated) */}
        <aside className="lg:col-span-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-xs font-semibold text-slate-900 dark:text-white">
              Pastas compartilhadas ({shares.length})
            </h2>
          </div>
          <ul className="divide-y divide-slate-100 dark:divide-slate-800/80">
            {shares.map((s) => {
              const selected = s.id === selectedShareId;
              return (
                <li key={s.id}>
                  <button
                    type="button"
                    onClick={() => setSelectedShareId(s.id)}
                    className={`w-full text-left px-4 py-3 transition-colors ${
                      selected
                        ? 'bg-sky-50 dark:bg-sky-950/50 text-sky-900 dark:text-sky-100'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/50 text-slate-700 dark:text-slate-300'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold truncate">{s.name}</span>
                      <span
                        className={`text-[11px] whitespace-nowrap shrink-0 ${
                          s.access === 'write'
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {s.access === 'write' ? 'Leitura/Envio' : 'Leitura'}
                      </span>
                    </div>
                    {s.comment && (
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                        {s.comment}
                      </div>
                    )}
                    {(s.isDelegated || s.expiresAt) && (
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 mt-1 text-[11px]">
                        {s.isDelegated && s.delegatedBy && (
                          <span className="inline-flex items-center gap-1 text-sky-700 dark:text-sky-400">
                            <Share2 className="h-3 w-3" />
                            Por {s.delegatedBy}
                          </span>
                        )}
                        {s.expiresAt && (
                          <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400">
                            <Clock className="h-3 w-3" />
                            {formatExpirationLabel(s.expiresAt)}
                          </span>
                        )}
                      </div>
                    )}
                  </button>
                </li>
              );
            })}
          </ul>
        </aside>

        {/* Right column: Active Share File Browser */}
        <section
          onDragOver={(e) => {
            if (!canWriteCurrent) return;
            e.preventDefault();
            setDraggingOver(true);
          }}
          onDragLeave={() => setDraggingOver(false)}
          onDrop={handleDrop}
          className={`lg:col-span-9 rounded-lg border bg-white dark:bg-slate-900 transition-colors ${
            draggingOver
              ? 'border-sky-500 ring-2 ring-sky-500/20'
              : 'border-slate-200 dark:border-slate-800'
          }`}
        >
          {/* Toolbar & Breadcrumb */}
          <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 border-b border-slate-200 dark:border-slate-800">
            <div className="flex items-center gap-1.5 text-xs min-w-0 flex-wrap">
              <button
                type="button"
                onClick={() => void loadFiles(selectedShareId, '')}
                className="font-mono font-semibold text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap"
              >
                /{activeShare?.name}
              </button>
              {breadcrumbParts.map((part, idx) => {
                const target = breadcrumbParts.slice(0, idx + 1).join('/');
                return (
                  <React.Fragment key={target}>
                    <ChevronRight className="h-3.5 w-3.5 text-slate-400 shrink-0" />
                    <button
                      type="button"
                      onClick={() => void loadFiles(selectedShareId, target)}
                      className="font-mono text-slate-700 dark:text-slate-200 hover:underline truncate max-w-[160px]"
                    >
                      {part}
                    </button>
                  </React.Fragment>
                );
              })}
            </div>

            <div className="flex items-center gap-2 flex-wrap">
              {canDelegateAny && (
                <button
                  type="button"
                  onClick={() => setShowDelegationsPanel((prev) => !prev)}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    showDelegationsPanel
                      ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/50 text-sky-800 dark:text-sky-200'
                      : 'border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800'
                  }`}
                >
                  <Users className="h-3.5 w-3.5" />
                  Compartilhados ({myDelegations.length})
                </button>
              )}

              {canDelegateCurrent && (
                <button
                  type="button"
                  onClick={openShareCurrentFolder}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-sky-200 dark:border-sky-800 bg-sky-50/70 dark:bg-sky-950/40 px-3 py-1.5 text-xs font-medium text-sky-800 dark:text-sky-300 hover:bg-sky-100 dark:hover:bg-sky-900/50 whitespace-nowrap"
                >
                  <Share2 className="h-3.5 w-3.5" />
                  Compartilhar pasta
                </button>
              )}

              <button
                type="button"
                onClick={() => {
                  void loadFiles(selectedShareId, subPath);
                  void loadDelegations();
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Atualizar
              </button>

              {canWriteCurrent && (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      setNewFolderName('');
                      setMkdirOpen(true);
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
                  >
                    <FolderPlus className="h-3.5 w-3.5" />
                    Nova pasta
                  </button>

                  <input
                    ref={fileInputRef}
                    type="file"
                    multiple
                    className="hidden"
                    onChange={(e) => {
                      if (e.target.files?.length) {
                        void handleUploadFiles(e.target.files);
                      }
                    }}
                  />
                  <button
                    type="button"
                    disabled={uploadState !== null}
                    onClick={() => fileInputRef.current?.click()}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-3.5 py-1.5 text-xs font-medium text-white disabled:opacity-60 whitespace-nowrap"
                  >
                    <Upload className="h-3.5 w-3.5" />
                    Enviar arquivos
                  </button>
                </>
              )}
            </div>
          </div>

          {/* Delegated/Timed Share Banner */}
          {activeShare && (activeShare.isDelegated || activeShare.expiresAt) && (
            <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-2.5 border-b border-slate-100 dark:border-slate-800/80 bg-amber-50/60 dark:bg-amber-950/20 text-xs">
              <div className="flex flex-wrap items-center gap-3 text-slate-700 dark:text-slate-300">
                {activeShare.isDelegated && activeShare.delegatedBy && (
                  <span className="inline-flex items-center gap-1.5">
                    <Share2 className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                    Compartilhado com você por <strong>{activeShare.delegatedBy}</strong>
                  </span>
                )}
                {activeShare.expiresAt && (
                  <span className="inline-flex items-center gap-1.5 text-amber-800 dark:text-amber-300 font-medium">
                    <Clock className="h-3.5 w-3.5" />
                    Acesso temporário ({formatExpirationLabel(activeShare.expiresAt)})
                  </span>
                )}
              </div>
              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                Samba: [{activeShare.name}]
              </span>
            </div>
          )}

          {/* Collapsible Active Delegations Panel */}
          {showDelegationsPanel && (
            <div className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 px-5 py-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
                    Compartilhamentos ativos com colaboradores
                  </h3>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                    Cada liberação funciona na Web e no Samba (SMB) e expira automaticamente no
                    prazo escolhido.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setShowDelegationsPanel(false)}
                  className="text-xs text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
                >
                  Ocultar
                </button>
              </div>

              {myDelegations.length === 0 ? (
                <div className="rounded-lg border border-dashed border-slate-300 dark:border-slate-700 px-4 py-4 text-center text-xs text-slate-500 dark:text-slate-400">
                  Você ainda não compartilhou pastas ou arquivos com outros colaboradores. Use o
                  botão <strong>Compartilhar pasta</strong> ou o ícone{' '}
                  <strong>Compartilhar</strong> em qualquer item.
                </div>
              ) : (
                <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
                  {myDelegations.map((grant) => (
                    <div
                      key={grant.id}
                      className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium text-slate-900 dark:text-white">
                            {grant.itemName}
                          </span>
                          <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            SMB: [{grant.sambaShareName}]
                          </span>
                        </div>
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                          <span>
                            Para: <strong className="text-slate-700 dark:text-slate-200">{grant.targetUsername}</strong>
                          </span>
                          <span>
                            {grant.access === 'write' ? 'Leitura e escrita' : 'Somente leitura'}
                          </span>
                          <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400">
                            <Clock className="h-3 w-3" />
                            {formatExpirationLabel(grant.expiresAt)}
                          </span>
                        </div>
                      </div>

                      <button
                        type="button"
                        disabled={revokingId === grant.id}
                        onClick={() => void handleRevokeDelegation(grant)}
                        className="rounded border border-red-200 dark:border-red-900/70 px-2.5 py-1 text-xs font-medium text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 disabled:opacity-50 whitespace-nowrap"
                      >
                        {revokingId === grant.id ? 'Revogando...' : 'Revogar'}
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Search & access note */}
          <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 border-b border-slate-100 dark:border-slate-800/80">
            <div className="relative flex-1 min-w-[200px] max-w-sm">
              <Search className="h-3.5 w-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Buscar arquivo ou pasta..."
                className="w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 pl-8 pr-3 py-1.5 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-sky-600 focus:outline-none"
              />
            </div>

            <div className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
              {canWriteCurrent
                ? 'Arraste arquivos para enviar (máx. 100 MB) · Clique em PDFs e imagens para visualizar'
                : 'Acesso somente leitura — visualização de PDF/imagens e download liberados'}
            </div>
          </div>

          {/* Live upload progress bar */}
          {uploadState && (
            <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 bg-sky-50/70 dark:bg-sky-950/30">
              <div className="flex items-center justify-between text-xs mb-1.5">
                <span className="font-medium text-sky-900 dark:text-sky-200 truncate">
                  Enviando ({uploadState.index}/{uploadState.total}): {uploadState.fileName}
                </span>
                <span className="font-mono tabular-nums text-sky-700 dark:text-sky-300">
                  {uploadState.percent}%
                </span>
              </div>
              <div className="h-1.5 w-full rounded-full bg-sky-200/70 dark:bg-sky-900 overflow-hidden">
                <div
                  className="h-full bg-sky-700 dark:bg-sky-400 transition-all"
                  style={{ width: `${uploadState.percent}%` }}
                />
              </div>
            </div>
          )}

          {/* File table */}
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="px-5 py-3">Nome</th>
                  <th className="px-4 py-3 text-right">Tamanho</th>
                  <th className="px-4 py-3">Modificado em</th>
                  <th className="px-5 py-3 text-right">Ações</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {subPath && (
                  <tr className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td colSpan={4} className="px-5 py-2.5">
                      <button
                        type="button"
                        onClick={() => {
                          const parent = breadcrumbParts.slice(0, -1).join('/');
                          void loadFiles(selectedShareId, parent);
                        }}
                        className="inline-flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-sky-700 dark:hover:text-sky-400"
                      >
                        <ArrowLeft className="h-3.5 w-3.5" />
                        Voltar para pasta anterior
                      </button>
                    </td>
                  </tr>
                )}

                {loadingFiles ? (
                  <tr>
                    <td colSpan={4} className="px-5 py-10 text-center text-xs text-slate-500">
                      Carregando arquivos...
                    </td>
                  </tr>
                ) : filteredEntries.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-5 py-12 text-center">
                      <div className="text-sm font-medium text-slate-700 dark:text-slate-300">
                        {search ? 'Nenhum item encontrado para essa busca.' : 'Esta pasta está vazia.'}
                      </div>
                      {!search && canWriteCurrent && (
                        <button
                          type="button"
                          onClick={() => fileInputRef.current?.click()}
                          className="mt-3 inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-3.5 py-2 text-xs font-medium text-white"
                        >
                          <Upload className="h-3.5 w-3.5" />
                          Enviar primeiro arquivo
                        </button>
                      )}
                    </td>
                  </tr>
                ) : (
                  filteredEntries.map((entry) => (
                    <tr
                      key={entry.relativePath}
                      className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      <td className="px-5 py-3">
                        {entry.isDirectory ? (
                          <button
                            type="button"
                            onClick={() => void loadFiles(selectedShareId, entry.relativePath)}
                            className="inline-flex items-center gap-2.5 text-sm font-medium text-slate-900 dark:text-white hover:text-sky-700 dark:hover:text-sky-400"
                          >
                            <Folder className="h-4 w-4 text-sky-600 dark:text-sky-400 shrink-0" />
                            <span>{entry.name}</span>
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() =>
                              entry.previewKind
                                ? setPreviewEntry(entry)
                                : void handleDownload(entry)
                            }
                            className="inline-flex items-center gap-2.5 text-sm text-slate-800 dark:text-slate-200 hover:text-sky-700 dark:hover:text-sky-400 text-left"
                          >
                            {entry.previewKind === 'pdf' ? (
                              <FileText className="h-4 w-4 text-rose-500 dark:text-rose-400 shrink-0" />
                            ) : entry.previewKind === 'image' ? (
                              <ImageIcon className="h-4 w-4 text-indigo-500 dark:text-indigo-400 shrink-0" />
                            ) : (
                              <FileIcon className="h-4 w-4 text-slate-400 shrink-0" />
                            )}
                            <span>{entry.name}</span>
                          </button>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                        {entry.isDirectory ? '—' : formatBytes(entry.sizeBytes)}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                        {new Date(entry.modifiedAt).toLocaleString('pt-BR', {
                          dateStyle: 'short',
                          timeStyle: 'short',
                        })}
                      </td>
                      <td className="px-5 py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          {entry.isDirectory ? (
                            <button
                              type="button"
                              onClick={() => void loadFiles(selectedShareId, entry.relativePath)}
                              className="rounded border border-slate-200 dark:border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                            >
                              Abrir
                            </button>
                          ) : (
                            <>
                              {entry.previewKind && (
                                <button
                                  type="button"
                                  onClick={() => setPreviewEntry(entry)}
                                  className="inline-flex items-center gap-1 rounded border border-sky-200 dark:border-sky-800 bg-sky-50/70 dark:bg-sky-950/40 px-2.5 py-1 text-xs font-medium text-sky-800 dark:text-sky-300 hover:bg-sky-100 dark:hover:bg-sky-900/50"
                                >
                                  <Eye className="h-3 w-3" />
                                  Visualizar
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => void handleDownload(entry)}
                                className="inline-flex items-center gap-1 rounded border border-slate-200 dark:border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                              >
                                <Download className="h-3 w-3" />
                                Baixar
                              </button>
                            </>
                          )}

                          {canDelegateCurrent && (
                            <button
                              type="button"
                              onClick={() => openShareEntry(entry)}
                              className="inline-flex items-center gap-1 rounded border border-slate-200 dark:border-slate-700 px-2 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                              title={`Compartilhar "${entry.name}" com outro colaborador`}
                            >
                              <Share2 className="h-3 w-3" />
                              Compartilhar
                            </button>
                          )}

                          {canWriteCurrent &&
                            (confirmDeletePath === entry.relativePath ? (
                              <div className="inline-flex items-center gap-1">
                                <button
                                  type="button"
                                  disabled={busyAction}
                                  onClick={() => void handleDeleteItem(entry)}
                                  className="rounded bg-red-600 hover:bg-red-700 px-2 py-1 text-xs font-medium text-white"
                                >
                                  Confirmar
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeletePath(null)}
                                  className="rounded border border-slate-200 dark:border-slate-700 px-2 py-1 text-xs text-slate-600 dark:text-slate-300"
                                >
                                  Não
                                </button>
                              </div>
                            ) : (
                              <button
                                type="button"
                                onClick={() => setConfirmDeletePath(entry.relativePath)}
                                className="inline-flex items-center gap-1 rounded border border-red-200 dark:border-red-900/70 px-2 py-1 text-xs font-medium text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40"
                                aria-label={`Excluir ${entry.name}`}
                              >
                                <Trash2 className="h-3 w-3" />
                                Excluir
                              </button>
                            ))}
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      {/* Inline PDF / Image Preview Modal */}
      {previewEntry && token && selectedShareId && (
        <FilePreviewModal
          shareId={selectedShareId}
          entry={previewEntry}
          previewableEntries={previewableEntries}
          token={token}
          onClose={() => setPreviewEntry(null)}
          onSelectEntry={(next) => setPreviewEntry(next)}
          onDownload={(item) => void handleDownload(item)}
        />
      )}

      {/* Collaborator Timed Sharing Modal */}
      {shareTarget && token && (
        <ShareDelegationModal
          open={Boolean(shareTarget)}
          shareId={shareTarget.shareId}
          shareName={shareTarget.shareName}
          itemType={shareTarget.itemType}
          subPath={shareTarget.subPath}
          itemName={shareTarget.itemName}
          token={token}
          onClose={() => setShareTarget(null)}
          onCreated={(grant, warning) => {
            setNotice({
              kind: 'ok',
              text:
                `Compartilhamento criado para ${grant.targetUsername} (SMB [${grant.sambaShareName}] e Web` +
                `${grant.expiresAt ? `, ${formatExpirationLabel(grant.expiresAt)}` : ''}).` +
                (warning ? ` Aviso: ${warning}` : ''),
            });
            setShowDelegationsPanel(true);
            void loadDelegations();
          }}
        />
      )}

      {/* Create Subfolder Modal */}
      {mkdirOpen && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4"
        >
          <div className="w-full max-w-sm rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl">
            <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Nova pasta em /{activeShare?.name}
              </h3>
              <button
                type="button"
                onClick={() => setMkdirOpen(false)}
                className="text-slate-400 hover:text-slate-600"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handleCreateFolder} className="p-5 space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Nome da pasta
                </label>
                <input
                  type="text"
                  required
                  autoFocus
                  value={newFolderName}
                  onChange={(e) => setNewFolderName(e.target.value)}
                  placeholder="ex.: Relatórios 2026"
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setMkdirOpen(false)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  disabled={busyAction}
                  className="rounded-lg bg-sky-700 hover:bg-sky-800 px-3.5 py-1.5 text-xs font-medium text-white disabled:opacity-60"
                >
                  Criar pasta
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
