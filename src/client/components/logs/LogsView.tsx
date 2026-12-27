import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CalendarClock,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  FileJson,
  Folder,
  Info,
  List,
  Pause,
  Play,
  Radio,
  RefreshCw,
  Save,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  User,
} from 'lucide-react';
import {
  DEFAULT_LOG_RETENTION_DAYS,
  MAX_LOG_RETENTION_DAYS,
  MIN_LOG_RETENTION_DAYS,
  type LogEntry,
  type LogLevel,
  type LogRetentionConfig,
  type LogSource,
  type LogStorageStats,
  type LogViewMode,
} from '../../../shared/types';
import {
  formatDetailedLogExportLine,
  formatDetailedTimestamp,
  formatSimpleDateTime,
  summarizeLogEntrySimple,
} from '../../../shared/logFormatting';
import { useAuth } from '../../context/AuthContext';
import { apiDownloadText, apiRequest, useLiveLogStream } from '../../services/api';
import { copyTextToClipboard } from '../../utils/clipboard';

const VIEW_MODE_STORAGE_KEY = 'sambaguard_logs_view_mode';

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
  { value: 'info', label: 'Informação' },
  { value: 'audit', label: 'Auditoria' },
  { value: 'warn', label: 'Alerta' },
  { value: 'error', label: 'Erro' },
];

const RETENTION_PRESETS = [
  { days: 1, label: '1 dia' },
  { days: 3, label: '3 dias' },
  { days: 7, label: '7 dias (1 semana)' },
  { days: 15, label: '15 dias' },
  { days: 30, label: '30 dias' },
  { days: 90, label: '90 dias' },
  { days: 365, label: '1 ano' },
];

type PeriodSelection = 'live' | '1' | '3' | '7' | 'all';

function readStoredViewMode(): LogViewMode | null {
  try {
    const val = window.localStorage.getItem(VIEW_MODE_STORAGE_KEY);
    if (val === 'simple' || val === 'detailed') return val;
  } catch {
    // Ignore storage access errors
  }
  return null;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export function LogsView() {
  const { token, hasPermission } = useAuth();
  const canRead = hasPermission('logs:read');
  const { entries: liveEntries, status, paused, togglePause, clearView } = useLiveLogStream(
    token,
    canRead
  );

  // Two log display models: 'simple' (most simplified) vs 'detailed' (most detailed)
  const [viewMode, setViewMode] = useState<LogViewMode>(() => readStoredViewMode() ?? 'simple');
  const [period, setPeriod] = useState<PeriodSelection>('live');
  const [historyEntries, setHistoryEntries] = useState<LogEntry[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(false);

  // Filters
  const [sourceFilter, setSourceFilter] = useState<'all' | LogSource>('all');
  const [levelFilter, setLevelFilter] = useState<'all' | LogLevel>('all');
  const [search, setSearch] = useState('');
  const [autoScroll, setAutoScroll] = useState(true);

  // Expandable entries & copy feedback
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const [expandAllDetailed, setExpandAllDetailed] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Retention configuration state
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [retentionSettings, setRetentionSettings] = useState<LogRetentionConfig>({
    retentionDays: DEFAULT_LOG_RETENTION_DAYS,
    defaultViewMode: 'simple',
    updatedAt: '',
  });
  const [storageStats, setStorageStats] = useState<LogStorageStats | null>(null);
  const [canConfigure, setCanConfigure] = useState(false);
  const [draftRetentionDays, setDraftRetentionDays] = useState<number>(DEFAULT_LOG_RETENTION_DAYS);
  const [draftDefaultMode, setDraftDefaultMode] = useState<LogViewMode>('simple');
  const [savingSettings, setSavingSettings] = useState(false);

  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const bottomRef = useRef<HTMLDivElement | null>(null);

  const handleSelectViewMode = (mode: LogViewMode) => {
    setViewMode(mode);
    try {
      window.localStorage.setItem(VIEW_MODE_STORAGE_KEY, mode);
    } catch {
      // Ignore storage restrictions
    }
  };

  const loadSettings = useCallback(async () => {
    if (!token || !canRead) return;
    try {
      const res = await apiRequest<{
        settings: LogRetentionConfig;
        stats: LogStorageStats;
        canConfigure: boolean;
      }>('/api/logs/settings', { token });
      setRetentionSettings(res.settings);
      setStorageStats(res.stats);
      setCanConfigure(Boolean(res.canConfigure));
      setDraftRetentionDays(res.settings.retentionDays);
      setDraftDefaultMode(res.settings.defaultViewMode);
      if (!readStoredViewMode()) {
        setViewMode(res.settings.defaultViewMode);
      }
    } catch {
      // Keep defaults on transient error
    }
  }, [token, canRead]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const loadHistory = useCallback(
    async (selectedPeriod: PeriodSelection) => {
      if (!token || !canRead || selectedPeriod === 'live') return;
      setLoadingHistory(true);
      try {
        const res = await apiRequest<{ entries: LogEntry[]; retentionDays: number }>(
          `/api/logs?days=${encodeURIComponent(selectedPeriod)}&limit=3000`,
          { token }
        );
        setHistoryEntries(res.entries);
      } catch (err) {
        setNotice({
          kind: 'err',
          text: err instanceof Error ? err.message : 'Erro ao carregar histórico de logs.',
        });
      } finally {
        setLoadingHistory(false);
      }
    },
    [token, canRead]
  );

  useEffect(() => {
    if (period !== 'live') {
      void loadHistory(period);
    }
  }, [period, loadHistory]);

  // Combine persisted history + live incoming events when viewing historical period
  const baseEntries = useMemo(() => {
    if (period === 'live') return liveEntries;
    const byId = new Map<string, LogEntry>();
    for (const entry of historyEntries) {
      byId.set(entry.id, entry);
    }
    for (const entry of liveEntries) {
      byId.set(entry.id, entry);
    }
    return Array.from(byId.values()).sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  }, [period, historyEntries, liveEntries]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return baseEntries.filter((entry) => {
      if (sourceFilter !== 'all' && entry.source !== sourceFilter) return false;
      if (levelFilter !== 'all' && entry.level !== levelFilter) return false;
      if (q) {
        const simple = summarizeLogEntrySimple(entry);
        return (
          entry.message.toLowerCase().includes(q) ||
          entry.action.toLowerCase().includes(q) ||
          simple.title.toLowerCase().includes(q) ||
          simple.category.toLowerCase().includes(q) ||
          entry.id.toLowerCase().includes(q) ||
          (entry.username && entry.username.toLowerCase().includes(q)) ||
          (entry.share && entry.share.toLowerCase().includes(q)) ||
          (entry.clientIp && entry.clientIp.toLowerCase().includes(q)) ||
          (entry.host && entry.host.toLowerCase().includes(q))
        );
      }
      return true;
    });
  }, [baseEntries, sourceFilter, levelFilter, search]);

  useEffect(() => {
    if (autoScroll && !paused && period === 'live') {
      bottomRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
    }
  }, [filtered.length, autoScroll, paused, period]);

  const handleSaveRetention = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || !canConfigure || savingSettings) return;
    setSavingSettings(true);
    setNotice(null);
    try {
      const res = await apiRequest<{
        settings: LogRetentionConfig;
        stats: LogStorageStats;
        prunedFiles: number;
      }>('/api/logs/settings', {
        method: 'PUT',
        token,
        body: {
          retentionDays: draftRetentionDays,
          defaultViewMode: draftDefaultMode,
        },
      });
      setRetentionSettings(res.settings);
      setStorageStats(res.stats);
      setNotice({
        kind: 'ok',
        text: `Retenção salva: logs mantidos por ${res.settings.retentionDays} ${
          res.settings.retentionDays === 1 ? 'dia' : 'dias'
        }${res.prunedFiles > 0 ? ` (${res.prunedFiles} arquivo(s) expirado(s) removido(s))` : ''}.`,
      });
      if (period !== 'live') {
        await loadHistory(period);
      }
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Não foi possível salvar a retenção de logs.',
      });
    } finally {
      setSavingSettings(false);
    }
  };

  const handleExport = async (format: 'log' | 'json') => {
    if (!token) return;
    setNotice(null);
    try {
      const params = new URLSearchParams();
      params.set('mode', viewMode);
      params.set('format', format);
      params.set('days', period === 'live' ? 'all' : period);
      if (sourceFilter !== 'all') params.set('source', sourceFilter);
      if (levelFilter !== 'all') params.set('level', levelFilter);
      if (search.trim()) params.set('search', search.trim());

      const modeSlug = viewMode === 'simple' ? 'simplificado' : 'detalhado';
      const periodSlug =
        period === 'live' || period === 'all'
          ? `${retentionSettings.retentionDays}d`
          : `${period}d`;
      const ext = format === 'json' ? 'json' : 'log';
      await apiDownloadText(
        `/api/logs/export?${params.toString()}`,
        token,
        `sambaguard-logs-${modeSlug}-${periodSlug}.${ext}`
      );
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Não foi possível exportar o arquivo de logs.',
      });
    }
  };

  const toggleExpandEntry = (id: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleCopyEntry = (entry: LogEntry) => {
    const text = formatDetailedLogExportLine(entry);
    void copyTextToClipboard(text).then((ok) => {
      if (!ok) return;
      setCopiedId(entry.id);
      window.setTimeout(() => setCopiedId((cur) => (cur === entry.id ? null : cur)), 1800);
    });
  };

  const periodOptions = useMemo(() => {
    const days = retentionSettings.retentionDays;
    const opts: Array<{ value: PeriodSelection; label: string }> = [
      { value: 'live', label: 'Tempo real' },
      { value: '1', label: 'Últimas 24h' },
    ];
    if (days >= 3) opts.push({ value: '3', label: 'Últimos 3 dias' });
    if (days >= 7) opts.push({ value: '7', label: 'Últimos 7 dias (1 semana)' });
    if (days !== 1 && days !== 3 && days !== 7) {
      opts.push({ value: 'all', label: `Todo o histórico (${days} dias)` });
    } else if (days === 7) {
      // '7' already represents the full 7-day retention
    }
    return opts;
  }, [retentionSettings.retentionDays]);

  return (
    <div className="space-y-4">
      {notice && (
        <div
          className={`flex items-center justify-between gap-3 rounded-lg border px-4 py-2.5 text-xs ${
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
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="underline underline-offset-2 font-medium shrink-0"
          >
            Fechar
          </button>
        </div>
      )}

      {/* Primary Toolbar: Mode Switcher + Stream Status + Retention + Export */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-5 py-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          {/* Two Log Models Switcher */}
          <div className="flex flex-wrap items-center gap-3">
            <div
              role="group"
              aria-label="Modelo de exibição dos logs"
              className="inline-flex items-center rounded-lg bg-slate-100 dark:bg-slate-800 p-1"
            >
              <button
                type="button"
                onClick={() => handleSelectViewMode('simple')}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  viewMode === 'simple'
                    ? 'bg-sky-700 text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                <List className="h-3.5 w-3.5" />
                Simplificado
              </button>
              <button
                type="button"
                onClick={() => handleSelectViewMode('detailed')}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  viewMode === 'detailed'
                    ? 'bg-sky-700 text-white shadow-xs'
                    : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                <Terminal className="h-3.5 w-3.5" />
                Detalhado
              </button>
            </div>

            <div className="flex items-center gap-2 text-xs">
              <Radio
                className={`h-3.5 w-3.5 shrink-0 ${
                  status === 'connected' && !paused
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : status === 'reconnecting'
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-slate-400'
                }`}
              />
              <span className="text-slate-700 dark:text-slate-300 whitespace-nowrap">
                {status === 'connected'
                  ? paused
                    ? 'Pausado'
                    : 'Ao vivo'
                  : status === 'reconnecting'
                    ? 'Reconectando...'
                    : status === 'denied'
                      ? 'Sem permissão'
                      : 'Conectando...'}
              </span>
              <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">
                ·
              </span>
              <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                {filtered.length} {filtered.length === 1 ? 'evento' : 'eventos'}
              </span>
            </div>
          </div>

          {/* Actions */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => {
                setSettingsOpen((prev) => !prev);
                if (!settingsOpen) void loadSettings();
              }}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                settingsOpen
                  ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/50 text-sky-700 dark:text-sky-300'
                  : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800'
              }`}
            >
              <CalendarClock className="h-3.5 w-3.5" />
              Retenção: {retentionSettings.retentionDays}{' '}
              {retentionSettings.retentionDays === 1 ? 'dia' : 'dias'}
            </button>

            <button
              type="button"
              onClick={togglePause}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
              {paused ? 'Retomar' : 'Pausar'}
            </button>

            {period === 'live' ? (
              <button
                type="button"
                onClick={clearView}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Limpar tela
              </button>
            ) : (
              <button
                type="button"
                disabled={loadingHistory}
                onClick={() => void loadHistory(period)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap disabled:opacity-60"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loadingHistory ? 'animate-spin' : ''}`} />
                Atualizar
              </button>
            )}

            <button
              type="button"
              onClick={() => void handleExport('log')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-3.5 py-1.5 text-xs font-medium text-white whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" />
              Exportar .log
            </button>

            {viewMode === 'detailed' && (
              <button
                type="button"
                onClick={() => void handleExport('json')}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <FileJson className="h-3.5 w-3.5" />
                JSON
              </button>
            )}
          </div>
        </div>

        {/* Collapsible Retention Configuration Panel */}
        {settingsOpen && (
          <form
            onSubmit={handleSaveRetention}
            className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-4"
          >
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
                  Armazenamento e Retenção de Logs
                </h3>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                  Os logs são gravados diariamente em disco e limpos automaticamente após o prazo
                  definido (padrão: 7 dias / 1 semana).
                </p>
              </div>

              {storageStats && (
                <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-600 dark:text-slate-400 font-mono tabular-nums">
                  <span>{storageStats.storedDaysCount} dia(s) gravado(s)</span>
                  <span aria-hidden="true">·</span>
                  <span>{storageStats.totalEventsStored} eventos</span>
                  <span aria-hidden="true">·</span>
                  <span>{formatBytes(storageStats.totalSizeBytes)} em disco</span>
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-end">
              <div className="lg:col-span-7 space-y-2">
                <label
                  htmlFor="log-retention-days"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Guardar logs por quantos dias ({MIN_LOG_RETENTION_DAYS} a {MAX_LOG_RETENTION_DAYS} dias)
                </label>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    id="log-retention-days"
                    type="number"
                    min={MIN_LOG_RETENTION_DAYS}
                    max={MAX_LOG_RETENTION_DAYS}
                    disabled={!canConfigure || savingSettings}
                    value={draftRetentionDays}
                    onChange={(e) => {
                      const val = Number.parseInt(e.target.value, 10);
                      setDraftRetentionDays(
                        Number.isNaN(val)
                          ? DEFAULT_LOG_RETENTION_DAYS
                          : Math.min(Math.max(val, MIN_LOG_RETENTION_DAYS), MAX_LOG_RETENTION_DAYS)
                      );
                    }}
                    className="w-24 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-mono tabular-nums disabled:opacity-60"
                  />
                  <div className="flex flex-wrap gap-1.5">
                    {RETENTION_PRESETS.map((preset) => (
                      <button
                        key={preset.days}
                        type="button"
                        disabled={!canConfigure || savingSettings}
                        onClick={() => setDraftRetentionDays(preset.days)}
                        className={`rounded-md border px-2.5 py-1 text-[11px] font-medium transition-colors disabled:opacity-60 ${
                          draftRetentionDays === preset.days
                            ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/60 text-sky-700 dark:text-sky-300'
                            : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800'
                        }`}
                      >
                        {preset.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div className="lg:col-span-3 space-y-2">
                <label
                  htmlFor="log-default-mode"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Modelo padrão de abertura
                </label>
                <select
                  id="log-default-mode"
                  disabled={!canConfigure || savingSettings}
                  value={draftDefaultMode}
                  onChange={(e) => setDraftDefaultMode(e.target.value as LogViewMode)}
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 disabled:opacity-60"
                >
                  <option value="simple">Simplificado (resumo direto)</option>
                  <option value="detailed">Detalhado (técnico completo)</option>
                </select>
              </div>

              <div className="lg:col-span-2 flex justify-end">
                {canConfigure ? (
                  <button
                    type="submit"
                    disabled={savingSettings}
                    className="w-full lg:w-auto inline-flex items-center justify-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-1.5 text-xs font-medium text-white disabled:opacity-60 whitespace-nowrap"
                  >
                    <Save className="h-3.5 w-3.5" />
                    {savingSettings ? 'Salvando...' : 'Salvar'}
                  </button>
                ) : (
                  <span className="text-[11px] text-slate-500 dark:text-slate-400">
                    Somente leitura
                  </span>
                )}
              </div>
            </div>
          </form>
        )}
      </div>

      {/* Filters & Period Row */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={
              viewMode === 'simple'
                ? 'Buscar por evento, usuário ou pasta...'
                : 'Filtrar por mensagem, ação, usuário, IP, pasta, host ou UUID...'
            }
            className="w-full rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 pl-9 pr-3 py-2 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-sky-600 focus:outline-none"
          />
        </div>

        <select
          aria-label="Período dos logs"
          value={period}
          onChange={(e) => setPeriod(e.target.value as PeriodSelection)}
          className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200"
        >
          {periodOptions.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        {viewMode === 'detailed' && (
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
        )}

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

        {period === 'live' && (
          <label className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3 py-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer whitespace-nowrap">
            <input
              type="checkbox"
              checked={autoScroll}
              onChange={(e) => setAutoScroll(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-300 text-sky-700"
            />
            Auto-scroll
          </label>
        )}
      </div>

      {/* MODEL 1: SIMPLIFIED VIEW (ultra-clean, human-readable) */}
      {viewMode === 'simple' && (
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
          <div className="flex items-center justify-between px-5 py-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
            <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
              Visualização Simplificada — eventos traduzidos em linguagem direta (clique em um item
              para ver o resumo completo)
            </span>
            {loadingHistory && (
              <span className="text-xs text-sky-700 dark:text-sky-400">Carregando histórico...</span>
            )}
          </div>

          <div className="h-[520px] overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800/80">
            {filtered.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                {loadingHistory
                  ? 'Carregando histórico de eventos...'
                  : 'Nenhum evento encontrado para o período e filtros selecionados.'}
              </div>
            ) : (
              <>
                {filtered.map((entry) => {
                  const summary = summarizeLogEntrySimple(entry);
                  const isOpen = expandedIds.has(entry.id);
                  return (
                    <button
                      key={entry.id}
                      type="button"
                      onClick={() => toggleExpandEntry(entry.id)}
                      className="w-full text-left px-5 py-3 hover:bg-slate-50/80 dark:hover:bg-slate-800/40 transition-colors"
                    >
                      <div className="flex items-center justify-between gap-4">
                        <div className="flex items-center gap-3 min-w-0">
                          <span
                            className={`h-7 w-7 rounded-lg flex items-center justify-center shrink-0 ${
                              entry.level === 'error'
                                ? 'bg-red-50 dark:bg-red-950/50 text-red-600 dark:text-red-400'
                                : entry.level === 'warn'
                                  ? 'bg-amber-50 dark:bg-amber-950/50 text-amber-600 dark:text-amber-400'
                                  : entry.level === 'audit'
                                    ? 'bg-sky-50 dark:bg-sky-950/50 text-sky-700 dark:text-sky-400'
                                    : 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-400'
                            }`}
                          >
                            {entry.level === 'error' ? (
                              <ShieldAlert className="h-3.5 w-3.5" />
                            ) : entry.level === 'warn' ? (
                              <AlertTriangle className="h-3.5 w-3.5" />
                            ) : entry.level === 'audit' ? (
                              <ShieldCheck className="h-3.5 w-3.5" />
                            ) : (
                              <Info className="h-3.5 w-3.5" />
                            )}
                          </span>

                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                              <span className="text-xs font-semibold text-slate-900 dark:text-white">
                                {summary.title}
                              </span>
                              <span className="text-[11px] text-slate-400 dark:text-slate-500">
                                · {summary.category}
                              </span>
                            </div>

                            {(entry.username || entry.share) && (
                              <div className="mt-0.5 flex flex-wrap items-center gap-3 text-[11px] text-slate-500 dark:text-slate-400">
                                {entry.username && (
                                  <span className="inline-flex items-center gap-1">
                                    <User className="h-3 w-3 shrink-0" />
                                    {entry.username}
                                  </span>
                                )}
                                {entry.share && (
                                  <span className="inline-flex items-center gap-1 font-mono">
                                    <Folder className="h-3 w-3 shrink-0" />[{entry.share}]
                                  </span>
                                )}
                              </div>
                            )}

                            {isOpen && summary.subtitle && (
                              <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                                {entry.message}
                              </p>
                            )}
                          </div>
                        </div>

                        <div className="flex items-center gap-2 shrink-0 text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                          <span>{formatSimpleDateTime(entry.timestamp)}</span>
                        </div>
                      </div>
                    </button>
                  );
                })}
                <div ref={bottomRef} />
              </>
            )}
          </div>
        </section>
      )}

      {/* MODEL 2: DETAILED VIEW (maximum technical & forensic detail) */}
      {viewMode === 'detailed' && (
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 text-slate-100 overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 border-b border-slate-800 bg-slate-900/90 text-[11px] text-slate-400">
            <div className="flex items-center gap-2 font-mono">
              <Terminal className="h-3.5 w-3.5 text-sky-400" />
              <span>
                Modo Detalhado Forense — timestamp completo (ms), origem, nível, ação, usuário, IP,
                compartilhamento, host, PID e payload JSON
              </span>
            </div>
            <button
              type="button"
              onClick={() => setExpandAllDetailed((prev) => !prev)}
              className="text-sky-400 hover:text-sky-300 font-medium whitespace-nowrap"
            >
              {expandAllDetailed ? 'Recolher todos JSONs' : 'Expandir todos JSONs'}
            </button>
          </div>

          <div className="h-[520px] overflow-y-auto p-3 font-mono text-xs leading-relaxed">
            {filtered.length === 0 ? (
              <div className="h-full flex items-center justify-center text-slate-500">
                {loadingHistory
                  ? 'Carregando histórico técnico de logs...'
                  : 'Aguardando eventos de smbd, nmbd ou auditoria...'}
              </div>
            ) : (
              <div className="space-y-1">
                {filtered.map((entry) => {
                  const expanded = expandAllDetailed || expandedIds.has(entry.id);
                  return (
                    <div
                      key={entry.id}
                      className="rounded border border-transparent hover:border-slate-800 hover:bg-slate-900/80 transition-colors"
                    >
                      <div className="flex items-start gap-2 px-2 py-1.5">
                        <button
                          type="button"
                          onClick={() => toggleExpandEntry(entry.id)}
                          aria-label={expanded ? 'Recolher detalhes' : 'Expandir detalhes técnicos'}
                          className="mt-0.5 text-slate-500 hover:text-slate-200 shrink-0"
                        >
                          {expanded ? (
                            <ChevronDown className="h-3.5 w-3.5" />
                          ) : (
                            <ChevronRight className="h-3.5 w-3.5" />
                          )}
                        </button>

                        <div className="flex-1 min-w-0 space-y-0.5">
                          <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
                            <span className="text-slate-400 tabular-nums whitespace-nowrap">
                              {formatDetailedTimestamp(entry.timestamp)}
                            </span>
                            <span className="text-indigo-300 uppercase whitespace-nowrap">
                              [{entry.source}]
                            </span>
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
                            <span className="text-cyan-300">action={entry.action}</span>
                            {entry.username && (
                              <span className="text-sky-300">user={entry.username}</span>
                            )}
                            {entry.clientIp && (
                              <span className="text-fuchsia-300">ip={entry.clientIp}</span>
                            )}
                            {entry.share && (
                              <span className="text-amber-300">share={entry.share}</span>
                            )}
                            {entry.host && (
                              <span className="text-slate-400">host={entry.host}</span>
                            )}
                            {typeof entry.pid === 'number' && (
                              <span className="text-slate-500">pid={entry.pid}</span>
                            )}
                          </div>
                          <div className="text-slate-200 break-words">{entry.message}</div>
                        </div>

                        <button
                          type="button"
                          onClick={() => handleCopyEntry(entry)}
                          title="Copiar linha técnica completa"
                          className="text-slate-500 hover:text-slate-200 p-1 shrink-0"
                        >
                          {copiedId === entry.id ? (
                            <Check className="h-3.5 w-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                        </button>
                      </div>

                      {expanded && (
                        <div className="mx-7 mb-2 rounded-md border border-slate-800 bg-slate-900/90 p-3 text-[11px] space-y-2">
                          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-4 gap-y-1 text-slate-300">
                            <div>
                              <span className="text-slate-500">ID: </span>
                              <span className="select-all">{entry.id}</span>
                            </div>
                            <div>
                              <span className="text-slate-500">ISO UTC: </span>
                              <span className="select-all">{entry.timestamp}</span>
                            </div>
                            <div>
                              <span className="text-slate-500">Origem / Nível: </span>
                              <span>
                                {entry.source} / {entry.level}
                              </span>
                            </div>
                            <div>
                              <span className="text-slate-500">Host / PID: </span>
                              <span>
                                {entry.host ?? '—'} / {entry.pid ?? '—'}
                              </span>
                            </div>
                            <div>
                              <span className="text-slate-500">Usuário: </span>
                              <span>{entry.username ?? '—'}</span>
                            </div>
                            <div>
                              <span className="text-slate-500">IP Cliente: </span>
                              <span>{entry.clientIp ?? '—'}</span>
                            </div>
                            <div>
                              <span className="text-slate-500">Compartilhamento: </span>
                              <span>{entry.share ?? '—'}</span>
                            </div>
                            <div className="sm:col-span-2">
                              <span className="text-slate-500">Ação técnica: </span>
                              <span className="text-cyan-300">{entry.action}</span>
                            </div>
                          </div>
                          <pre className="overflow-x-auto rounded bg-slate-950 p-2.5 text-[11px] text-slate-300 border border-slate-800/80">
                            {JSON.stringify(entry, null, 2)}
                          </pre>
                        </div>
                      )}
                    </div>
                  );
                })}
                <div ref={bottomRef} />
              </div>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
