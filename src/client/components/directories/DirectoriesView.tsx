import React, { useCallback, useEffect, useState } from 'react';
import {
  ChevronRight,
  FileText,
  Folder,
  FolderPlus,
  KeyRound,
  Share2,
  X,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';
import type { DirectoryEntry } from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import { apiRequest } from '../../services/api';

interface ListingResponse {
  rootPath: string;
  currentPath: string;
  relativePath: string;
  entries: DirectoryEntry[];
}

interface DirectoryOptionsResponse {
  owners: string[];
  groups: string[];
}

const POSIX_MODE_PRESETS: Array<{ value: string; label: string }> = [
  { value: '2770', label: '2770 — rwxrws--- (Equipe com herança de grupo · Recomendado)' },
  { value: '2775', label: '2775 — rwxrwsr-x (Equipe grava, outros leem · SetGID)' },
  { value: '0770', label: '0770 — rwxrwx--- (Proprietário e grupo com leitura/escrita)' },
  { value: '0775', label: '0775 — rwxrwxr-x (Proprietário/grupo gravam, leitura geral)' },
  { value: '0750', label: '0750 — rwxr-x--- (Proprietário grava, grupo somente leitura)' },
  { value: '0755', label: '0755 — rwxr-xr-x (Proprietário grava, leitura pública)' },
  { value: '0700', label: '0700 — rwx------ (Acesso privado somente ao proprietário)' },
  { value: '1777', label: '1777 — rwxrwxrwt (Diretório público com sticky bit)' },
];

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function DirectoriesView({
  onShareDirectory,
}: {
  onShareDirectory: (fullPath: string) => void;
}) {
  const { token, hasPermission } = useAuth();
  const [listing, setListing] = useState<ListingResponse | null>(null);
  const [currentRel, setCurrentRel] = useState('');
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [ownerOptions, setOwnerOptions] = useState<string[]>(['root', 'sambaguard']);
  const [groupOptions, setGroupOptions] = useState<string[]>(['colaboradores', 'sambashare', 'root']);

  // Create directory modal state
  const [mkdirOpen, setMkdirOpen] = useState(false);
  const [newDirName, setNewDirName] = useState('');
  const [newDirMode, setNewDirMode] = useState('2770');
  const [newDirOwner, setNewDirOwner] = useState('root');
  const [newDirGroup, setNewDirGroup] = useState('colaboradores');

  // POSIX permissions modal state
  const [permTarget, setPermTarget] = useState<DirectoryEntry | null>(null);
  const [permOwner, setPermOwner] = useState('root');
  const [permGroup, setPermGroup] = useState('sambashare');
  const [permBits, setPermBits] = useState(0o0770);
  const [saving, setSaving] = useState(false);

  const canWriteDir = hasPermission('directories:write');
  const canCreateShare = hasPermission('shares:write');

  const fetchOptions = useCallback(async () => {
    if (!token) return;
    try {
      const opts = await apiRequest<DirectoryOptionsResponse>('/api/directories/options', {
        token,
      });
      if (opts.owners.length > 0) {
        setOwnerOptions(opts.owners);
        setNewDirOwner((prev) => (opts.owners.includes(prev) ? prev : opts.owners[0]));
      }
      if (opts.groups.length > 0) {
        setGroupOptions(opts.groups);
        setNewDirGroup((prev) => (opts.groups.includes(prev) ? prev : opts.groups[0]));
      }
    } catch {
      // Keep fallback options
    }
  }, [token]);

  const fetchDir = useCallback(
    async (relPath: string) => {
      if (!token) return;
      setLoading(true);
      try {
        const query = relPath ? `?path=${encodeURIComponent(relPath)}` : '';
        const res = await apiRequest<ListingResponse>(`/api/directories${query}`, { token });
        setListing(res);
        setCurrentRel(res.relativePath);
      } catch (err) {
        setNotice({
          kind: 'err',
          text: err instanceof Error ? err.message : 'Erro ao listar diretório.',
        });
      } finally {
        setLoading(false);
      }
    },
    [token]
  );

  useEffect(() => {
    void fetchDir('');
    void fetchOptions();
  }, [fetchDir, fetchOptions]);

  const handleCreateDir = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token) return;
    setSaving(true);
    setNotice(null);
    try {
      await apiRequest('/api/directories/mkdir', {
        method: 'POST',
        token,
        body: {
          parentPath: currentRel || undefined,
          name: newDirName,
          modeOctal: newDirMode,
          owner: newDirOwner,
          group: newDirGroup,
        },
      });
      setMkdirOpen(false);
      setNewDirName('');
      setNotice({ kind: 'ok', text: `Diretório "${newDirName}" criado com modo ${newDirMode}.` });
      await fetchDir(currentRel);
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao criar diretório.',
      });
    } finally {
      setSaving(false);
    }
  };

  const openPermEditor = (entry: DirectoryEntry) => {
    setPermTarget(entry);
    setPermOwner(entry.owner);
    setPermGroup(entry.group);
    setPermBits(parseInt(entry.modeOctal, 8) || 0o0770);
  };

  const toggleBit = (bit: number) => {
    setPermBits((prev) => prev ^ bit);
  };

  const handleSavePermissions = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || !permTarget) return;
    setSaving(true);
    setNotice(null);
    const octal = permBits.toString(8).padStart(4, '0');
    try {
      await apiRequest('/api/directories/permissions', {
        method: 'PUT',
        token,
        body: {
          path: permTarget.path,
          modeOctal: octal,
          owner: permOwner,
          group: permGroup,
        },
      });
      setNotice({
        kind: 'ok',
        text: `Permissões POSIX de "${permTarget.name}" atualizadas para ${octal} (${permOwner}:${permGroup}).`,
      });
      setPermTarget(null);
      await fetchDir(currentRel);
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao salvar permissões.',
      });
    } finally {
      setSaving(false);
    }
  };

  const breadcrumbs = currentRel ? currentRel.split('/').filter(Boolean) : [];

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

      {/* Breadcrumb bar + mkdir */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-5 py-3.5">
        <nav aria-label="Navegação de diretórios" className="flex items-center flex-wrap gap-1.5 text-sm">
          <button
            type="button"
            onClick={() => void fetchDir('')}
            className="font-mono text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline"
          >
            {listing?.rootPath ?? '/srv/samba'}
          </button>
          {breadcrumbs.map((segment, idx) => {
            const target = breadcrumbs.slice(0, idx + 1).join('/');
            return (
              <React.Fragment key={target}>
                <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
                <button
                  type="button"
                  onClick={() => void fetchDir(target)}
                  className="font-mono text-xs font-medium text-slate-700 dark:text-slate-200 hover:text-sky-700 dark:hover:text-sky-400"
                >
                  {segment}
                </button>
              </React.Fragment>
            );
          })}
        </nav>

        {canWriteDir && (
          <button
            type="button"
            onClick={() => {
              void fetchOptions();
              setMkdirOpen(true);
            }}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-3.5 py-2 text-xs font-medium text-white whitespace-nowrap shrink-0"
          >
            <FolderPlus className="h-3.5 w-3.5" />
            Nova pasta
          </button>
        )}
      </div>

      {/* Directory table */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="px-5 py-3">Nome</th>
                <th className="px-4 py-3">Permissões POSIX</th>
                <th className="px-4 py-3">Proprietário : Grupo</th>
                <th className="px-4 py-3">Compartilhamento</th>
                <th className="px-4 py-3 text-right">Tamanho</th>
                <th className="px-5 py-3 text-right">Ações</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {loading ? (
                <tr>
                  <td colSpan={6} className="px-5 py-10 text-center text-sm text-slate-500">
                    Lendo sistema de arquivos...
                  </td>
                </tr>
              ) : !listing || listing.entries.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-5 py-10 text-center text-sm text-slate-500">
                    Este diretório está vazio.
                  </td>
                </tr>
              ) : (
                listing.entries.map((entry) => (
                  <tr
                    key={entry.path}
                    className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors"
                  >
                    <td className="px-5 py-3">
                      {entry.isDirectory ? (
                        <button
                          type="button"
                          onClick={() => void fetchDir(entry.relativePath)}
                          className="inline-flex items-center gap-2.5 font-medium text-slate-900 dark:text-white hover:text-sky-700 dark:hover:text-sky-400"
                        >
                          <Folder className="h-4 w-4 text-sky-700 dark:text-sky-400 shrink-0" />
                          <span className="font-mono text-xs">{entry.name}/</span>
                        </button>
                      ) : (
                        <div className="inline-flex items-center gap-2.5 text-slate-700 dark:text-slate-300">
                          <FileText className="h-4 w-4 text-slate-400 shrink-0" />
                          <span className="font-mono text-xs">{entry.name}</span>
                        </div>
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap tabular-nums">
                      {entry.modeSymbolic}{' '}
                      <span className="text-slate-400">({entry.modeOctal})</span>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {entry.owner}:{entry.group}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-600 dark:text-slate-400">
                      {entry.linkedShares.length > 0 ? (
                        <span className="font-mono text-sky-700 dark:text-sky-400">
                          {entry.linkedShares.map((n) => `[${n}]`).join(', ')}
                        </span>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                      {entry.isDirectory ? '—' : formatSize(entry.sizeBytes)}
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        {canWriteDir && (
                          <button
                            type="button"
                            onClick={() => openPermEditor(entry)}
                            className="inline-flex items-center gap-1 rounded border border-slate-200 dark:border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                          >
                            <KeyRound className="h-3 w-3" />
                            POSIX
                          </button>
                        )}
                        {entry.isDirectory && canCreateShare && entry.linkedShares.length === 0 && (
                          <button
                            type="button"
                            onClick={() => onShareDirectory(entry.path)}
                            className="inline-flex items-center gap-1 rounded border border-sky-200 dark:border-sky-900 px-2.5 py-1 text-xs font-medium text-sky-700 dark:text-sky-400 hover:bg-sky-50 dark:hover:bg-sky-950/40"
                          >
                            <Share2 className="h-3 w-3" />
                            Compartilhar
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

      {/* Create directory modal */}
      {mkdirOpen && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4"
        >
          <div className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                Criar subdiretório Linux
              </h3>
              <button type="button" onClick={() => setMkdirOpen(false)} className="text-slate-400">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleCreateDir} className="p-6 space-y-4">
              <div>
                <label
                  htmlFor="mkdir-name"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Nome da pasta
                </label>
                <input
                  id="mkdir-name"
                  type="text"
                  required
                  value={newDirName}
                  onChange={(e) => setNewDirName(e.target.value)}
                  placeholder="ex.: documentos-rh"
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                />
              </div>

              <div>
                <label
                  htmlFor="mkdir-mode"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Modo octal (permissões POSIX)
                </label>
                <select
                  id="mkdir-mode"
                  required
                  value={newDirMode}
                  onChange={(e) => setNewDirMode(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                >
                  {POSIX_MODE_PRESETS.map((preset) => (
                    <option key={preset.value} value={preset.value}>
                      {preset.label}
                    </option>
                  ))}
                </select>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label
                    htmlFor="mkdir-owner"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Proprietário
                  </label>
                  <select
                    id="mkdir-owner"
                    required
                    value={newDirOwner}
                    onChange={(e) => setNewDirOwner(e.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                  >
                    {ownerOptions.map((owner) => (
                      <option key={owner} value={owner}>
                        {owner}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label
                    htmlFor="mkdir-group"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Grupo
                  </label>
                  <select
                    id="mkdir-group"
                    required
                    value={newDirGroup}
                    onChange={(e) => setNewDirGroup(e.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                  >
                    {groupOptions.map((grp) => (
                      <option key={grp} value={grp}>
                        {grp}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="flex justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setMkdirOpen(false)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-sm font-medium text-white disabled:opacity-60"
                >
                  Criar diretório
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* POSIX Permission Matrix Modal */}
      {permTarget && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4"
        >
          <div className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  Permissões POSIX — {permTarget.name}
                </h3>
                <p className="font-mono text-xs text-slate-500 mt-0.5">{permTarget.path}</p>
              </div>
              <button type="button" onClick={() => setPermTarget(null)} className="text-slate-400">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleSavePermissions} className="p-6 space-y-5">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label
                    htmlFor="perm-owner"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Proprietário (chown user)
                  </label>
                  <select
                    id="perm-owner"
                    required
                    value={permOwner}
                    onChange={(e) => setPermOwner(e.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono text-slate-900 dark:text-slate-100"
                  >
                    {Array.from(new Set([permOwner, ...ownerOptions])).map((owner) => (
                      <option key={owner} value={owner}>
                        {owner}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label
                    htmlFor="perm-group"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Grupo (chown group)
                  </label>
                  <select
                    id="perm-group"
                    required
                    value={permGroup}
                    onChange={(e) => setPermGroup(e.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono text-slate-900 dark:text-slate-100"
                  >
                    {Array.from(new Set([permGroup, ...groupOptions])).map((grp) => (
                      <option key={grp} value={grp}>
                        {grp}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 dark:border-slate-800 overflow-hidden">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 text-slate-500">
                      <th className="px-4 py-2 text-left font-medium">Escopo</th>
                      <th className="px-4 py-2 text-center font-medium">Leitura (r)</th>
                      <th className="px-4 py-2 text-center font-medium">Escrita (w)</th>
                      <th className="px-4 py-2 text-center font-medium">Execução (x)</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                    {[
                      { label: 'Proprietário', r: 0o400, w: 0o200, x: 0o100 },
                      { label: 'Grupo', r: 0o040, w: 0o020, x: 0o010 },
                      { label: 'Outros', r: 0o004, w: 0o002, x: 0o001 },
                    ].map((row) => (
                      <tr key={row.label}>
                        <td className="px-4 py-2.5 font-medium text-slate-800 dark:text-slate-200">
                          {row.label}
                        </td>
                        {[row.r, row.w, row.x].map((bit) => (
                          <td key={bit} className="px-4 py-2.5 text-center">
                            <input
                              type="checkbox"
                              checked={(permBits & bit) !== 0}
                              onChange={() => toggleBit(bit)}
                              className="h-4 w-4 rounded border-slate-300 text-sky-700"
                            />
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="flex items-center justify-between text-xs">
                <label className="inline-flex items-center gap-2 font-medium text-slate-700 dark:text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={(permBits & 0o2000) !== 0}
                    onChange={() => toggleBit(0o2000)}
                    className="h-4 w-4 rounded border-slate-300 text-sky-700"
                  />
                  Bit SetGID (2xxx — herdar grupo em novos arquivos)
                </label>
                <span className="font-mono text-sm font-semibold text-sky-700 dark:text-sky-400 tabular-nums">
                  {permBits.toString(8).padStart(4, '0')}
                </span>
              </div>

              <div className="flex justify-end gap-2.5 pt-2 border-t border-slate-200 dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => setPermTarget(null)}
                  className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300"
                >
                  Cancelar
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-sm font-medium text-white disabled:opacity-60"
                >
                  Aplicar chmod/chown
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
