import React, { useCallback, useEffect, useState } from 'react';
import {
  RefreshCw,
  RotateCcw,
  Play,
  Square,
  ArrowUpRight,
  CheckCircle2,
  AlertTriangle,
  Copy,
  Check,
  ExternalLink,
} from 'lucide-react';
import type { LogEntry, MdnsMode, SystemOverview } from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import { apiRequest } from '../../services/api';
import { copyTextToClipboard } from '../../utils/clipboard';

import type { SystemSettingsTab } from '../settings/SystemSettingsHubView';

export type NavSection =
  | 'overview'
  | 'files'
  | 'shares'
  | 'directories'
  | 'samba-users'
  | 'logs'
  | 'system-settings'
  | 'help';

function formatUptime(seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

function isSafeHttpUrl(url: string): boolean {
  return url.startsWith('http://') || url.startsWith('https://');
}

function formatMdnsModeLabel(mode: MdnsMode): string {
  if (mode === 'avahi') return 'Avahi';
  if (mode === 'native-mdns') return 'mDNS nativo';
  return 'Standby';
}

export function OverviewView({
  onNavigate,
}: {
  onNavigate: (section: NavSection, settingsTab?: SystemSettingsTab) => void;
}) {
  const { token, hasPermission } = useAuth();
  const [overview, setOverview] = useState<SystemOverview | null>(null);
  const [recentLogs, setRecentLogs] = useState<LogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyService, setBusyService] = useState<string | null>(null);
  const [copiedMdns, setCopiedMdns] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  const handleCopyMdnsUrl = (url: string) => {
    void copyTextToClipboard(url).then((ok) => {
      if (!ok) return;
      setCopiedMdns(true);
      window.setTimeout(() => setCopiedMdns(false), 2000);
    });
  };

  const loadData = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    try {
      const canReadLogs = hasPermission('logs:read');
      const [ov, logsRes] = await Promise.all([
        apiRequest<SystemOverview>('/api/system/overview', { token }),
        canReadLogs
          ? apiRequest<{ entries: LogEntry[] }>('/api/logs?limit=8', { token })
          : Promise.resolve<{ entries: LogEntry[] } | null>(null),
      ]);
      setOverview(ov);
      if (logsRes) {
        setRecentLogs(logsRes.entries.slice().reverse());
      }
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao carregar visão geral.',
      });
    } finally {
      setLoading(false);
    }
  }, [token, hasPermission]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleServiceAction = async (serviceName: string, action: string) => {
    if (!token) return;
    setBusyService(`${serviceName}:${action}`);
    setNotice(null);
    try {
      const res = await apiRequest<{ ok: boolean; message: string }>(
        `/api/system/service/${serviceName}/${action}`,
        { method: 'POST', token }
      );
      setNotice({ kind: 'ok', text: res.message });
      await loadData();
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao executar ação no serviço.',
      });
    } finally {
      setBusyService(null);
    }
  };

  const canControlService = hasPermission('service:control');

  if (loading && !overview) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div
              key={i}
              className="h-24 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 animate-pulse"
            />
          ))}
        </div>
        <div className="h-64 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 animate-pulse" />
      </div>
    );
  }

  return (
    <div className="space-y-8">
      {notice && (
        <div
          className={`flex items-center justify-between gap-4 rounded-lg border px-4 py-3 text-sm ${
            notice.kind === 'ok'
              ? 'border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300'
              : 'border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 text-red-700 dark:text-red-300'
          }`}
        >
          <div className="flex items-center gap-2.5">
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
            className="text-xs font-medium underline underline-offset-2 whitespace-nowrap shrink-0"
          >
            Fechar
          </button>
        </div>
      )}

      {/* Flat 4-column metric strip */}
      <section aria-label="Indicadores principais">
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          <button
            type="button"
            disabled={!hasPermission('shares:read')}
            onClick={() => hasPermission('shares:read') && onNavigate('shares')}
            className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 hover:border-sky-500/60 disabled:hover:border-slate-200 dark:disabled:hover:border-slate-800 disabled:cursor-default transition-colors"
          >
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Compartilhamentos SMB
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="text-2xl font-semibold text-slate-900 dark:text-white font-mono tabular-nums">
                {overview?.counts.activeShares ?? 0}
                <span className="text-sm font-normal text-slate-400">
                  /{overview?.counts.shares ?? 0}
                </span>
              </span>
              <span className="text-xs text-slate-500 dark:text-slate-400">ativos</span>
            </div>
          </button>

          <button
            type="button"
            disabled={!hasPermission('users:read')}
            onClick={() => hasPermission('users:read') && onNavigate('samba-users')}
            className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 hover:border-sky-500/60 disabled:hover:border-slate-200 dark:disabled:hover:border-slate-800 disabled:cursor-default transition-colors"
          >
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Contas Samba (pdbedit)
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="text-2xl font-semibold text-slate-900 dark:text-white font-mono tabular-nums">
                {overview?.counts.sambaUsers ?? 0}
              </span>
              <span className="text-xs text-slate-500 dark:text-slate-400">
                {overview?.counts.sambaGroups ?? 0}{' '}
                {(overview?.counts.sambaGroups ?? 0) === 1 ? 'grupo POSIX' : 'grupos POSIX'}
              </span>
            </div>
          </button>

          <button
            type="button"
            disabled={!hasPermission('rbac:manage')}
            onClick={() => hasPermission('rbac:manage') && onNavigate('system-settings', 'rbac')}
            className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 hover:border-sky-500/60 disabled:hover:border-slate-200 dark:disabled:hover:border-slate-800 disabled:cursor-default transition-colors"
          >
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Operadores do Painel
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="text-2xl font-semibold text-slate-900 dark:text-white font-mono tabular-nums">
                {overview?.counts.panelUsers ?? 0}
              </span>
              <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                {overview?.counts.activeSessions ?? 1}{' '}
                {(overview?.counts.activeSessions ?? 1) === 1 ? 'sessão ativa' : 'sessões ativas'}
              </span>
            </div>
          </button>

          <button
            type="button"
            disabled={!canControlService}
            onClick={() => canControlService && onNavigate('system-settings', 'network')}
            className="text-left rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 hover:border-sky-500/60 disabled:hover:border-slate-200 dark:disabled:hover:border-slate-800 disabled:cursor-default transition-colors"
          >
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Uptime do Host Linux
            </div>
            <div className="mt-2 flex items-baseline justify-between">
              <span className="text-2xl font-semibold text-slate-900 dark:text-white font-mono tabular-nums">
                {formatUptime(overview?.uptimeSeconds ?? 0)}
              </span>
              <span className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                {overview?.arch}
              </span>
            </div>
          </button>
        </div>
      </section>

      {/* Services & Host Specification */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <section className="lg:col-span-7 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col">
          <div className="flex items-center justify-between gap-4 px-5 py-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Serviços systemd e Daemons Samba
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Controle operacional de smbd, nmbd e serviço web
              </p>
            </div>
            <button
              type="button"
              onClick={() => void loadData()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Atualizar
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="px-5 py-3">Unidade</th>
                  <th className="px-4 py-3">Estado</th>
                  <th className="px-4 py-3 text-right">PID</th>
                  <th className="px-4 py-3 text-right">Memória</th>
                  <th className="px-5 py-3 text-right">Ações</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {overview?.services.map((svc) => (
                  <tr
                    key={svc.name}
                    className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors"
                  >
                    <td className="px-5 py-3.5 font-mono text-xs font-medium text-slate-900 dark:text-slate-100">
                      {svc.name}.service
                    </td>
                    <td className="px-4 py-3.5 text-xs font-medium">
                      <span
                        className={
                          svc.active
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-red-700 dark:text-red-400'
                        }
                      >
                        {svc.active ? 'Ativo (running)' : 'Parado (inactive)'}
                      </span>
                    </td>
                    <td className="px-4 py-3.5 text-right font-mono text-xs text-slate-600 dark:text-slate-400 tabular-nums">
                      {svc.pid || '—'}
                    </td>
                    <td className="px-4 py-3.5 text-right font-mono text-xs text-slate-600 dark:text-slate-400 tabular-nums">
                      {svc.memoryMb.toFixed(1)} MB
                    </td>
                    <td className="px-5 py-3.5 text-right">
                      {svc.name === 'sambaguard-web' ? (
                        <span className="text-xs text-slate-400">Painel atual</span>
                      ) : canControlService ? (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={busyService !== null}
                            onClick={() => void handleServiceAction(svc.name, 'reload')}
                            title="Recarregar smb.conf sem derrubar conexões"
                            className="inline-flex items-center gap-1 rounded border border-slate-200 dark:border-slate-700 px-2 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
                          >
                            <RefreshCw className="h-3 w-3" />
                            Recarregar
                          </button>
                          <button
                            type="button"
                            disabled={busyService !== null}
                            onClick={() => void handleServiceAction(svc.name, 'restart')}
                            title="Reiniciar daemon"
                            className="inline-flex items-center gap-1 rounded border border-slate-200 dark:border-slate-700 px-2 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
                          >
                            <RotateCcw className="h-3 w-3" />
                            Reiniciar
                          </button>
                          <button
                            type="button"
                            disabled={busyService !== null}
                            onClick={() =>
                              void handleServiceAction(svc.name, svc.active ? 'stop' : 'start')
                            }
                            className="inline-flex items-center gap-1 rounded border border-slate-200 dark:border-slate-700 px-2 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
                          >
                            {svc.active ? (
                              <>
                                <Square className="h-3 w-3" />
                                Parar
                              </>
                            ) : (
                              <>
                                <Play className="h-3 w-3" />
                                Iniciar
                              </>
                            )}
                          </button>
                        </div>
                      ) : (
                        <span className="text-xs text-slate-400">Somente leitura</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="lg:col-span-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 flex flex-col justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Ambiente do Servidor Linux
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Caminhos gerenciados e compatibilidade do host
            </p>

            <dl className="mt-5 space-y-3 text-sm divide-y divide-slate-100 dark:divide-slate-800/80">
              <div className="flex justify-between gap-4 pt-2 first:pt-0">
                <dt className="text-slate-500 dark:text-slate-400 shrink-0">Hostname</dt>
                <dd className="font-mono text-xs text-slate-900 dark:text-slate-100 truncate">
                  {overview?.hostname}
                </dd>
              </div>
              {overview?.mdns && isSafeHttpUrl(overview.mdns.url) && (
                <div className="pt-3 space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400 shrink-0">
                      Acesso local (.local)
                    </dt>
                    <span
                      className={`text-[11px] font-medium whitespace-nowrap ${
                        overview.mdns.active
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : 'text-slate-500 dark:text-slate-400'
                      }`}
                    >
                      {overview.mdns.active
                        ? `Ativo · ${formatMdnsModeLabel(overview.mdns.mode)}`
                        : formatMdnsModeLabel(overview.mdns.mode)}
                      {overview.mdns.ip ? ` · ${overview.mdns.ip}` : ''}
                    </span>
                  </div>
                  <dd className="flex items-center justify-between gap-2 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 px-2.5 py-1.5">
                    <a
                      href={overview.mdns.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 font-mono text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline truncate min-w-0"
                    >
                      <span className="truncate">{overview.mdns.url}</span>
                      <ExternalLink className="h-3 w-3 shrink-0" />
                    </a>
                    <button
                      type="button"
                      onClick={() => handleCopyMdnsUrl(overview.mdns!.url)}
                      className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
                    >
                      {copiedMdns ? (
                        <>
                          <Check className="h-3 w-3 text-emerald-600" />
                          Copiado
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" />
                          Copiar
                        </>
                      )}
                    </button>
                  </dd>
                </div>
              )}
              <div className="flex justify-between gap-4 pt-3">
                <dt className="text-slate-500 dark:text-slate-400 shrink-0">Sistema</dt>
                <dd className="text-xs font-medium text-slate-900 dark:text-slate-100 text-right truncate">
                  {overview?.osPrettyName}
                </dd>
              </div>
              <div className="flex justify-between gap-4 pt-3">
                <dt className="text-slate-500 dark:text-slate-400 shrink-0">Kernel</dt>
                <dd className="font-mono text-xs text-slate-900 dark:text-slate-100 truncate">
                  {overview?.kernel}
                </dd>
              </div>
              <div className="flex justify-between gap-4 pt-3">
                <dt className="text-slate-500 dark:text-slate-400 shrink-0">Arquivo smb.conf</dt>
                <dd className="font-mono text-xs text-slate-900 dark:text-slate-100 truncate">
                  {overview?.smbConfPath}
                </dd>
              </div>
              <div className="flex justify-between gap-4 pt-3">
                <dt className="text-slate-500 dark:text-slate-400 shrink-0">Raiz de pastas</dt>
                <dd className="font-mono text-xs text-slate-900 dark:text-slate-100 truncate">
                  {overview?.shareRootPath}
                </dd>
              </div>
              <div className="flex justify-between gap-4 pt-3">
                <dt className="text-slate-500 dark:text-slate-400 shrink-0">Diretório de logs</dt>
                <dd className="font-mono text-xs text-slate-900 dark:text-slate-100 truncate">
                  {overview?.logDirPath}
                </dd>
              </div>
            </dl>
          </div>
        </section>
      </div>

      {/* Recent Audit Events */}
      {hasPermission('logs:read') && (
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <div className="flex items-center justify-between gap-4 px-5 py-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Eventos recentes de auditoria e Samba
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Últimas operações gravadas em disco pelo motor de logs
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('logs')}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline whitespace-nowrap shrink-0"
            >
              Abrir console ao vivo
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="px-5 py-2.5 font-medium">Horário</th>
                  <th className="px-4 py-2.5 font-medium">Origem</th>
                  <th className="px-4 py-2.5 font-medium">Nível</th>
                  <th className="px-4 py-2.5 font-medium">Ação</th>
                  <th className="px-5 py-2.5 font-medium">Detalhes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {recentLogs.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-5 py-8 text-center text-slate-500">
                      Nenhum evento registrado ainda.
                    </td>
                  </tr>
                ) : (
                  recentLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                      <td className="px-5 py-2.5 font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap tabular-nums">
                        {new Date(log.timestamp).toLocaleTimeString('pt-BR')}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {log.source}
                      </td>
                      <td className="px-4 py-2.5 font-medium whitespace-nowrap">
                        <span
                          className={
                            log.level === 'error'
                              ? 'text-red-700 dark:text-red-400'
                              : log.level === 'warn'
                                ? 'text-amber-700 dark:text-amber-400'
                                : log.level === 'audit'
                                  ? 'text-sky-700 dark:text-sky-400'
                                  : 'text-slate-600 dark:text-slate-400'
                          }
                        >
                          {log.level === 'error'
                            ? 'Erro'
                            : log.level === 'warn'
                              ? 'Alerta'
                              : log.level === 'audit'
                                ? 'Auditoria'
                                : 'Info'}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {log.action}
                      </td>
                      <td className="px-5 py-2.5 text-slate-700 dark:text-slate-300 max-w-xl truncate">
                        {log.message}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
