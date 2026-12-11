import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Clock,
  File as FileIcon,
  Folder,
  Share2,
  Users,
  X,
} from 'lucide-react';
import type {
  CollaboratorOption,
  DelegatedItemType,
  DelegatedShareGrant,
} from '../../../shared/types';
import { apiRequest } from '../../services/api';

type ExpirationPreset =
  | '60'
  | '240'
  | '1440'
  | '4320'
  | '10080'
  | '43200'
  | 'custom'
  | 'never';

const EXPIRATION_OPTIONS: Array<{ value: ExpirationPreset; label: string }> = [
  { value: '60', label: '1 hora' },
  { value: '240', label: '4 horas' },
  { value: '1440', label: '24 horas (recomendado)' },
  { value: '4320', label: '3 dias' },
  { value: '10080', label: '7 dias' },
  { value: '43200', label: '30 dias' },
  { value: 'custom', label: 'Data e hora específica' },
  { value: 'never', label: 'Sem prazo de expiração' },
];

function getDefaultCustomDateTime(): string {
  const dt = new Date(Date.now() + 24 * 60 * 60 * 1000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
}

export function ShareDelegationModal({
  open,
  shareId,
  shareName,
  itemType,
  subPath,
  itemName,
  token,
  onClose,
  onCreated,
}: {
  open: boolean;
  shareId: string;
  shareName: string;
  itemType: DelegatedItemType;
  subPath: string;
  itemName: string;
  token: string;
  onClose: () => void;
  onCreated: (grant: DelegatedShareGrant, warning?: string) => void;
}) {
  const [collaborators, setCollaborators] = useState<CollaboratorOption[]>([]);
  const [loadingUsers, setLoadingUsers] = useState(false);
  const [targetUsername, setTargetUsername] = useState('');
  const [access, setAccess] = useState<'read' | 'write'>('read');
  const [expirationPreset, setExpirationPreset] = useState<ExpirationPreset>('1440');
  const [customExpiresAt, setCustomExpiresAt] = useState(getDefaultCustomDateTime);
  const [note, setNote] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open || !token) return;
    setError(null);
    setAccess('read');
    setExpirationPreset('1440');
    setCustomExpiresAt(getDefaultCustomDateTime());
    setNote('');
    setLoadingUsers(true);

    apiRequest<{ collaborators: CollaboratorOption[] }>('/api/files/collaborators', { token })
      .then((res) => {
        setCollaborators(res.collaborators);
        setTargetUsername((prev) => {
          if (prev && res.collaborators.some((c) => c.username === prev)) return prev;
          return res.collaborators[0]?.username || '';
        });
      })
      .catch((err) => {
        setError(
          err instanceof Error ? err.message : 'Não foi possível carregar os colaboradores.'
        );
      })
      .finally(() => setLoadingUsers(false));
  }, [open, token, shareId, subPath, itemType]);

  if (!open) return null;

  const isSingleFile = itemType === 'file';
  const itemLabel =
    itemType === 'share'
      ? `Pasta completa /${shareName}`
      : itemType === 'folder'
        ? `Subpasta /${shareName}/${subPath}`
        : `Arquivo ${itemName}`;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetUsername) {
      setError('Selecione um colaborador para compartilhar.');
      return;
    }

    setSubmitting(true);
    setError(null);

    try {
      const body: Record<string, unknown> = {
        shareId,
        itemType,
        subPath,
        targetUsername,
        access: isSingleFile ? 'read' : access,
        note: note.trim() || undefined,
      };

      if (expirationPreset === 'custom') {
        const parsed = new Date(customExpiresAt);
        if (Number.isNaN(parsed.getTime())) {
          setError('Informe uma data e hora válida para a expiração.');
          setSubmitting(false);
          return;
        }
        body.expiresAt = parsed.toISOString();
      } else if (expirationPreset !== 'never') {
        body.durationMinutes = Number(expirationPreset);
      } else {
        body.expiresAt = null;
      }

      const res = await apiRequest<{ grant: DelegatedShareGrant; warning?: string }>(
        '/api/files/delegations',
        {
          method: 'POST',
          token,
          body,
        }
      );

      onCreated(res.grant, res.warning);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Não foi possível criar o compartilhamento.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Compartilhar com colaborador"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4 overflow-y-auto"
    >
      <div className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl my-8">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2.5 min-w-0">
            <Share2 className="h-4 w-4 text-sky-600 dark:text-sky-400 shrink-0" />
            <div className="min-w-0">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Compartilhar com colaborador
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 truncate flex items-center gap-1 mt-0.5">
                {isSingleFile ? (
                  <FileIcon className="h-3 w-3 shrink-0" />
                ) : (
                  <Folder className="h-3 w-3 shrink-0" />
                )}
                <span className="font-mono truncate">{itemLabel}</span>
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 p-1"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5 space-y-4">
          {error && (
            <div className="flex items-start gap-2 rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 px-3 py-2.5 text-xs text-red-700 dark:text-red-300">
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {/* Target Collaborator */}
          <div>
            <label className="flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300">
              <Users className="h-3.5 w-3.5 text-slate-400" />
              Colaborador que receberá o acesso
            </label>
            {loadingUsers ? (
              <div className="mt-1.5 text-xs text-slate-500">Carregando lista de usuários...</div>
            ) : collaborators.length === 0 ? (
              <div className="mt-1.5 rounded-lg border border-amber-200 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/30 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
                Não há outros colaboradores ativos cadastrados no sistema.
              </div>
            ) : (
              <select
                required
                value={targetUsername}
                onChange={(e) => setTargetUsername(e.target.value)}
                className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
              >
                {collaborators.map((c) => (
                  <option key={c.username} value={c.username}>
                    {c.fullName} ({c.username})
                  </option>
                ))}
              </select>
            )}
          </div>

          {/* Access Level */}
          <div>
            <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              Nível de permissão
            </span>
            {isSingleFile ? (
              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs text-slate-700 dark:text-slate-300">
                <strong>Somente leitura</strong> — arquivos individuais são compartilhados apenas
                para visualização e download.
              </div>
            ) : (
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => setAccess('read')}
                  className={`text-left rounded-lg border px-3 py-2.5 transition-colors ${
                    access === 'read'
                      ? 'border-sky-600 bg-sky-50/70 dark:bg-sky-950/50 text-sky-900 dark:text-sky-100'
                      : 'border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                  }`}
                >
                  <div className="text-xs font-semibold">Somente leitura</div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                    Visualizar e baixar arquivos
                  </div>
                </button>
                <button
                  type="button"
                  onClick={() => setAccess('write')}
                  className={`text-left rounded-lg border px-3 py-2.5 transition-colors ${
                    access === 'write'
                      ? 'border-sky-600 bg-sky-50/70 dark:bg-sky-950/50 text-sky-900 dark:text-sky-100'
                      : 'border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                  }`}
                >
                  <div className="text-xs font-semibold">Leitura e escrita</div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                    Baixar, enviar e criar pastas
                  </div>
                </button>
              </div>
            )}
          </div>

          {/* Expiration Duration */}
          <div className="space-y-2">
            <label className="flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300">
              <Clock className="h-3.5 w-3.5 text-slate-400" />
              Tempo de validade do compartilhamento
            </label>
            <select
              value={expirationPreset}
              onChange={(e) => setExpirationPreset(e.target.value as ExpirationPreset)}
              className="block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
            >
              {EXPIRATION_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            {expirationPreset === 'custom' && (
              <div>
                <label className="block text-[11px] text-slate-500 dark:text-slate-400 mb-1">
                  Encerrar compartilhamento automaticamente em:
                </label>
                <input
                  type="datetime-local"
                  required
                  value={customExpiresAt}
                  onChange={(e) => setCustomExpiresAt(e.target.value)}
                  className="block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                />
              </div>
            )}
          </div>

          {/* Optional Note */}
          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Observação (opcional)
            </label>
            <input
              type="text"
              maxLength={140}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="ex.: Relatório para revisão desta semana"
              className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
            />
          </div>

          <div className="rounded-lg border border-sky-200 dark:border-sky-900/70 bg-sky-50/70 dark:bg-sky-950/30 px-3.5 py-2.5 text-xs text-sky-900 dark:text-sky-200">
            O acesso será liberado simultaneamente nos <strong>Arquivos Web</strong> e na rede{' '}
            <strong>Samba (SMB)</strong>. Ao atingir o prazo definido (ou se você revogar antes), o
            acesso será removido automaticamente dos dois ambientes.
          </div>

          <div className="flex justify-end gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
            >
              Cancelar
            </button>
            <button
              type="submit"
              disabled={submitting || loadingUsers || collaborators.length === 0}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-xs font-medium text-white disabled:opacity-60"
            >
              <Share2 className="h-3.5 w-3.5" />
              {submitting ? 'Compartilhando...' : 'Confirmar compartilhamento'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
