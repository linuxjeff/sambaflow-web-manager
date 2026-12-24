import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Download,
  Pause,
  Play,
  Search,
  Trash2,
  Radio,
} from 'lucide-react';
import type { LogLevel, LogSource } from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import { apiDownloadText, useLiveLogStream } from '../../services/api';

const SOURCE_OPTIONS: Array<{ value: 'all' | LogSource; label: string }> = [
  { value: 'all', label: 'Todas origens' },
  { value: 'smbd', label: 'smbd' },
  { value: 'nmbd', label: 'nmbd' },
  { value: 'audit', label: 'audit' },
  { value: 'systemd', label: 'systemd' },
  { value: 'panel', label: 'panel' },
];

const LEVEL_OPTIONS: Array<{ value: 'all' | LogLevel; label: string }> = [
  { value: 'all', label: 'Todos níveis' },
  { value: 'info', label: 'Info' },
  { value: 'audit', label: 'Auditoria' },
  { value: 'warn', label: 'Alerta' },
  { value: 'error', label: 'Erro' },
];

export function LogsView() {
  const { token, hasPermission } = useAuth();
  const canRead = hasPermission('logs:read');
  const { entries, status, paused, togglePause, clearView } = useLiveLogStream(token, canRead);

  const [sourceFilter, setSourceFilter] = useState<'all' | LogSource>('all');
  const [levelFilter, setLevelFilter] = useState<'all' | LogLevel>('all');
  const [search, setSearch] = useState('');
  const [autoScroll, setAutoScroll] = useState(true);
  const [exportError, setExportError] = useState<string | null>(null);
  const bottomRef = useRef<HTMLDivElement | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return entries.filter((entry) => {
      if (sourceFilter !== 'all' && entry.source !== sourceFilter) return false;
      if (levelFilter !== 'all' && entry.level !== levelFilter) return false;
      if (q) {
        return (
          entry.message.toLowerCase().includes(q) ||
          entry.action.toLowerCase().includes(q) ||
          (entry.username && entry.username.toLowerCase().includes(q)) ||
          (entry.share && entry.share.toLowerCase().includes(q))
        );
      }
      return true;
    });
  }, [entries, sourceFilter, levelFilter, search]);

  useEffect(() => {
    if (autoScroll && !paused) {
      bottomRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
    }
  }, [filtered.length, autoScroll, paused]);

  const handleExport = async () => {
    if (!token) return;
    setExportError(null);
    try {
      await apiDownloadText('/api/logs/export', token, 'sambaguard-logs.log');
    } catch (err) {
      setExportError(
        err instanceof Error ? err.message : 'Não foi possível exportar o arquivo de logs.'
      );
    }
  };

  return (
    <div className="space-y-4">
      {exportError && (
        <div className="flex items-center justify-between gap-3 rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 px-4 py-2.5 text-xs text-red-700 dark:text-red-300">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>{exportError}</span>
          </div>
          <button
            type="button"
            onClick={() => setExportError(null)}
            className="underline underline-offset-2 font-medium shrink-0"
          >
            Fechar
          </button>
        </div>
      )}
      {/* Live WebSocket toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-5 py-3.5">
        <div className="flex items-center gap-3 text-xs">
          <div className="inline-flex items-center gap-2 font-medium">
            <Radio
              className={`h-3.5 w-3.5 ${
                status === 'connected' && !paused
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : status === 'reconnecting'
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-slate-400'
              }`}
            />
            <span className="text-slate-800 dark:text-slate-200">
              {status === 'connected'
                ? paused
                  ? 'Stream pausado (buffer ativo)'
                  : 'WebSocket conectado (/ws/logs)'
                : status === 'reconnecting'
                  ? 'Reconectando stream...'
                  : status === 'denied'
                    ? 'Sem permissão para logs'
                    : 'Conectando ao stream...'}
            </span>
          </div>
          <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">
            ·
          </span>
          <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
            {filtered.length} eventos exibidos
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={togglePause}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
            {paused ? 'Retomar' : 'Pausar'}
          </button>

          <label className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-800 px-3 py-1.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer whitespace-nowrap">
            <input
              type="checkbox"
              checked={autoScroll}
              onChange={(e) => setAutoScroll(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-300 text-sky-700"
            />
            Auto-scroll
          </label>

          <button
            type="button"
            onClick={clearView}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Limpar tela
          </button>

          <button
            type="button"
            onClick={() => void handleExport()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-3.5 py-1.5 text-xs font-medium text-white whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            Exportar .log
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filtrar por mensagem, usuário, compartilhamento ou ação..."
            className="w-full rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 pl-9 pr-3 py-2 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-sky-600 focus:outline-none"
          />
        </div>

        <select
          aria-label="Filtrar origem do log"
          value={sourceFilter}
          onChange={(e) => setSourceFilter(e.target.value as 'all' | LogSource)}
          className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200"
        >
          {SOURCE_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <select
          aria-label="Filtrar nível do log"
          value={levelFilter}
          onChange={(e) => setLevelFilter(e.target.value as 'all' | LogLevel)}
          className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200"
        >
          {LEVEL_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      </div>

      {/* Console Output */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 text-slate-100 overflow-hidden">
        <div className="h-[520px] overflow-y-auto p-4 font-mono text-xs leading-relaxed">
          {filtered.length === 0 ? (
            <div className="h-full flex items-center justify-center text-slate-500">
              Aguardando eventos de smbd, nmbd ou auditoria...
            </div>
          ) : (
            <div className="space-y-1">
              {filtered.map((entry) => (
                <div
                  key={entry.id}
                  className="grid grid-cols-[84px_68px_68px_1fr] gap-3 py-1 px-2 rounded hover:bg-slate-900/90 items-baseline"
                >
                  <span className="text-slate-500 tabular-nums whitespace-nowrap">
                    {new Date(entry.timestamp).toLocaleTimeString('pt-BR', {
                      hour12: false,
                    })}
                  </span>
                  <span className="text-slate-400 uppercase truncate">{entry.source}</span>
                  <span
                    className={`font-semibold uppercase whitespace-nowrap ${
                      entry.level === 'error'
                        ? 'text-red-400'
                        : entry.level === 'warn'
                          ? 'text-amber-400'
                          : entry.level === 'audit'
                            ? 'text-sky-400'
                            : 'text-emerald-400'
                    }`}
                  >
                    {entry.level}
                  </span>
                  <div className="text-slate-200 break-words">
                    <span className="text-slate-400">[{entry.action}]</span>{' '}
                    {entry.username && (
                      <span className="text-sky-300">user={entry.username} </span>
                    )}
                    {entry.share && (
                      <span className="text-amber-300">share={entry.share} </span>
                    )}
                    <span>{entry.message}</span>
                  </div>
                </div>
              ))}
              <div ref={bottomRef} />
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
