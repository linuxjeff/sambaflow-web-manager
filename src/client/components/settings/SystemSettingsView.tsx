import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Globe,
  HardDrive,
  Network,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldCheck,
} from 'lucide-react';
import type { SystemSettings } from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import { apiRequest } from '../../services/api';
import { copyTextToClipboard } from '../../utils/clipboard';

const HTTP_PORT_PRESETS = [
  { port: 80, label: '80 (padrão)' },
  { port: 8080, label: '8080' },
  { port: 3000, label: '3000' },
];

const HTTPS_PORT_PRESETS = [
  { port: 443, label: '443 (padrão)' },
  { port: 8443, label: '8443' },
  { port: 9443, label: '9443' },
];

function sanitizeMdnsDraft(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/\.local$/i, '')
    .replace(/[^a-z0-9-]/g, '-')
    .replace(/-{2,}/g, '-')
    .slice(0, 63);
}

function isValidPortValue(num: number): boolean {
  return Number.isInteger(num) && (num === 80 || num === 443 || (num >= 1024 && num <= 65535));
}

export function SystemSettingsView({
  onOpenHelp,
  onOpenTls,
}: {
  onOpenHelp?: () => void;
  onOpenTls?: () => void;
}) {
  const { token } = useAuth();
  const [settings, setSettings] = useState<SystemSettings | null>(null);
  const [mdnsName, setMdnsName] = useState('');
  const [webPort, setWebPort] = useState('80');
  const [httpsPort, setHttpsPort] = useState('443');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [restarting, setRestarting] = useState(false);
  const [restartScheduledUrl, setRestartScheduledUrl] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'warn' | 'err'; text: string } | null>(null);

  const loadSettings = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    try {
      const res = await apiRequest<{ settings: SystemSettings }>('/api/system/settings', { token });
      setSettings(res.settings);
      setMdnsName(res.settings.mdnsName);
      setWebPort(String(res.settings.webPort));
      setHttpsPort(String(res.settings.httpsPort));
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao carregar configurações do sistema.',
      });
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const copyText = (key: string, text: string) => {
    void copyTextToClipboard(text).then((ok) => {
      if (!ok) return;
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 2000);
    });
  };

  const cleanPreviewHost = sanitizeMdnsDraft(mdnsName).replace(/^-+|-+$/g, '') || 'sambaguard';
  const parsedHttpPort = Number(webPort);
  const validHttpPreview = isValidPortValue(parsedHttpPort)
    ? parsedHttpPort
    : settings?.webPort ?? 80;
  const parsedHttpsPort = Number(httpsPort);
  const validHttpsPreview = isValidPortValue(parsedHttpsPort)
    ? parsedHttpsPort
    : settings?.httpsPort ?? 443;

  const tlsActive = Boolean(settings?.tlsEnabled);
  const smbUri = `smb://${cleanPreviewHost}.local`;
  const webUri = tlsActive
    ? validHttpsPreview === 443
      ? `https://${cleanPreviewHost}.local`
      : `https://${cleanPreviewHost}.local:${validHttpsPreview}`
    : validHttpPreview === 80
      ? `http://${cleanPreviewHost}.local`
      : `http://${cleanPreviewHost}.local:${validHttpPreview}`;

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || saving) return;
    setNotice(null);
    setRestartScheduledUrl(null);

    const cleanedMdns = sanitizeMdnsDraft(mdnsName).replace(/^-+|-+$/g, '');
    if (cleanedMdns.length < 2) {
      setNotice({
        kind: 'err',
        text: 'Informe um nome mDNS válido com pelo menos 2 caracteres (letras minúsculas, números e hífen).',
      });
      return;
    }

    const numericHttpPort = Number(webPort);
    if (!isValidPortValue(numericHttpPort)) {
      setNotice({
        kind: 'err',
        text: 'A porta HTTP deve ser 80, 443 ou um número entre 1024 e 65535.',
      });
      return;
    }

    const numericHttpsPort = Number(httpsPort);
    if (!isValidPortValue(numericHttpsPort)) {
      setNotice({
        kind: 'err',
        text: 'A porta HTTPS deve ser 443, 80 ou um número entre 1024 e 65535.',
      });
      return;
    }

    setSaving(true);
    try {
      const res = await apiRequest<{ settings: SystemSettings; warning?: string }>(
        '/api/system/settings',
        {
          method: 'PUT',
          token,
          body: {
            mdnsName: cleanedMdns,
            webPort: numericHttpPort,
            httpsPort: numericHttpsPort,
          },
        }
      );
      setSettings(res.settings);
      setMdnsName(res.settings.mdnsName);
      setWebPort(String(res.settings.webPort));
      setHttpsPort(String(res.settings.httpsPort));
      const targetPort = res.settings.tlsEnabled ? res.settings.httpsPort : res.settings.webPort;
      const targetProto = res.settings.tlsEnabled ? 'HTTPS' : 'HTTP';
      setNotice({
        kind: res.warning ? 'warn' : 'ok',
        text: res.warning
          ? res.warning
          : res.settings.restartRequired
            ? `Configurações salvas! Reinicie o serviço sambaguard-web para ativar ${targetProto} na porta ${targetPort}.`
            : `Configurações aplicadas: mDNS "${res.settings.mdnsName}.local", HTTP ${res.settings.webPort} e HTTPS ${res.settings.httpsPort}.`,
      });
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao salvar configurações do sistema.',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleRestartPanel = async () => {
    if (!token || restarting || !settings) return;
    setRestarting(true);
    setNotice(null);
    try {
      const res = await apiRequest<{
        ok: boolean;
        targetProtocol: 'http' | 'https';
        targetPort: number;
        mdnsName: string;
        warning?: string;
      }>('/api/system/restart', {
        method: 'POST',
        token,
      });

      const currentHost = window.location.hostname || `${res.mdnsName}.local`;
      const isDefault =
        (res.targetProtocol === 'http' && res.targetPort === 80) ||
        (res.targetProtocol === 'https' && res.targetPort === 443);
      const targetUrl = isDefault
        ? `${res.targetProtocol}://${currentHost}`
        : `${res.targetProtocol}://${currentHost}:${res.targetPort}`;

      if (res.warning) {
        setNotice({ kind: 'warn', text: res.warning });
      } else {
        setRestartScheduledUrl(targetUrl);
        setNotice({
          kind: 'ok',
          text: `Reinício agendado! Aguarde alguns segundos e acesse o painel em ${res.targetProtocol.toUpperCase()} na porta ${res.targetPort}.`,
        });
      }
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Não foi possível reiniciar o serviço web.',
      });
    } finally {
      setRestarting(false);
    }
  };

  if (loading && !settings) {
    return (
      <div className="space-y-6">
        <div className="h-48 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 animate-pulse" />
        <div className="h-40 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 animate-pulse" />
      </div>
    );
  }

  const targetProtoLabel = settings?.tlsEnabled ? 'HTTPS' : 'HTTP';
  const targetPortValue = settings?.tlsEnabled ? settings.httpsPort : settings?.webPort;

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900 dark:text-white">
            Configurações do Sistema
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Defina o nome de descoberta mDNS na rede local (.local) e as portas padrão HTTP (80) e HTTPS (443) do SambaGuard.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadSettings()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Recarregar
        </button>
      </div>

      {notice && (
        <div
          role={notice.kind === 'err' ? 'alert' : 'status'}
          className={`flex items-start justify-between gap-4 rounded-lg border px-4 py-3 text-sm ${
            notice.kind === 'ok'
              ? 'border-emerald-200 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300'
              : notice.kind === 'warn'
                ? 'border-amber-200 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/40 text-amber-800 dark:text-amber-300'
                : 'border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 text-red-700 dark:text-red-300'
          }`}
        >
          <div className="flex items-start gap-2.5">
            {notice.kind === 'ok' ? (
              <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
            ) : (
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
            )}
            <span>{notice.text}</span>
          </div>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-xs font-medium underline underline-offset-2 shrink-0"
          >
            Fechar
          </button>
        </div>
      )}

      {restartScheduledUrl && (
        <div className="rounded-lg border border-sky-200 dark:border-sky-900 bg-sky-50 dark:bg-sky-950/40 p-4 flex flex-wrap items-center justify-between gap-3">
          <div className="text-sm text-sky-900 dark:text-sky-200">
            <div className="font-semibold">Serviço reiniciando no novo endereço</div>
            <div className="text-xs mt-0.5 text-sky-700 dark:text-sky-300">
              Abra o novo endereço abaixo após 2 a 3 segundos:
            </div>
          </div>
          <a
            href={restartScheduledUrl}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-3.5 py-2 text-xs font-medium text-white whitespace-nowrap"
          >
            <ExternalLink className="h-3.5 w-3.5" />
            Abrir {restartScheduledUrl}
          </a>
        </div>
      )}

      <form onSubmit={handleSave} className="space-y-6">
        {/* Card 1: mDNS */}
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-5">
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-start gap-3">
              <div className="h-9 w-9 rounded-lg bg-sky-100 dark:bg-sky-950/70 text-sky-700 dark:text-sky-400 flex items-center justify-center shrink-0">
                <Globe className="h-4 w-4" />
              </div>
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  Nome mDNS (Rede Local / Avahi)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Permite acessar o servidor pelo nome amigável <span className="font-mono">.local</span> no GNOME Nautilus, macOS e Windows sem depender de IP fixo.
                </p>
              </div>
            </div>

            {settings && (
              <span
                className={`text-xs font-medium whitespace-nowrap ${
                  settings.mdns?.active
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                {settings.mdns?.active
                  ? settings.mdns.mode === 'avahi'
                    ? 'Ativo (Avahi)'
                    : 'Ativo (mDNS nativo)'
                  : 'Standby'}
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-start">
            <div>
              <label
                htmlFor="sys-mdns-name"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Nome do host mDNS
              </label>
              <div className="mt-1.5 flex rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 overflow-hidden focus-within:border-sky-600 focus-within:ring-2 focus-within:ring-sky-600/20">
                <input
                  id="sys-mdns-name"
                  type="text"
                  required
                  minLength={2}
                  maxLength={63}
                  value={mdnsName}
                  onChange={(e) => setMdnsName(sanitizeMdnsDraft(e.target.value))}
                  placeholder="ex.: sambaguard"
                  className="flex-1 min-w-0 bg-transparent px-3 py-2 text-sm font-mono text-slate-900 dark:text-slate-100 focus:outline-none"
                />
                <span className="inline-flex items-center px-3 bg-slate-100 dark:bg-slate-800 border-l border-slate-200 dark:border-slate-700 text-xs font-mono text-slate-500 dark:text-slate-400">
                  .local
                </span>
              </div>
              <p className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                Use apenas letras minúsculas, números e hífen (ex.: <span className="font-mono">arquivos-escritorio</span>).
              </p>
            </div>

            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-3.5 space-y-2.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-slate-700 dark:text-slate-300">
                  Endereços gerados na rede local
                </span>
                {settings?.mdns?.ip && (
                  <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    IP LAN: {settings.mdns.ip}
                  </span>
                )}
              </div>
              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <span className="text-slate-500 dark:text-slate-400">GNOME Nautilus (SMB): </span>
                  <span className="font-mono font-semibold text-slate-900 dark:text-white break-all">
                    {smbUri}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => copyText('smb', smbUri)}
                  className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
                >
                  {copiedKey === 'smb' ? (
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
              </div>
              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <span className="text-slate-500 dark:text-slate-400">Painel Web: </span>
                  <a
                    href={webUri}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 font-mono font-semibold text-sky-700 dark:text-sky-400 hover:underline break-all"
                  >
                    {webUri}
                    <ExternalLink className="h-3 w-3 shrink-0" />
                  </a>
                </div>
                <button
                  type="button"
                  onClick={() => copyText('web', webUri)}
                  className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
                >
                  {copiedKey === 'web' ? (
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
              </div>
            </div>
          </div>

          {settings?.mdns?.detail && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/40 px-3.5 py-2.5 text-xs text-slate-600 dark:text-slate-300">
              {settings.mdns.detail}
            </div>
          )}
        </section>

        {/* Card 2: HTTP & HTTPS Ports */}
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="flex items-start gap-3">
              <div className="h-9 w-9 rounded-lg bg-sky-100 dark:bg-sky-950/70 text-sky-700 dark:text-sky-400 flex items-center justify-center shrink-0">
                <Network className="h-4 w-4" />
              </div>
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  Portas do Servidor Web (HTTP e HTTPS)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Padrão: HTTP na porta <strong>80</strong> e HTTPS na porta <strong>443</strong>. Quando um certificado HTTPS é instalado, a porta HTTP é desativada automaticamente.
                </p>
              </div>
            </div>

            {settings && (
              <span className="text-xs font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                Em execução:{' '}
                <strong className="text-slate-900 dark:text-white">
                  {settings.activeProtocol.toUpperCase()} :{settings.activePort}
                </strong>
              </span>
            )}
          </div>

          {tlsActive && (
            <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/70 bg-emerald-50/80 dark:bg-emerald-950/30 px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs text-emerald-900 dark:text-emerald-200">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                <span>
                  <strong>HTTPS ativo:</strong> o acesso HTTP foi desativado automaticamente. O servidor utiliza exclusivamente a porta HTTPS <strong>{settings?.httpsPort}</strong>.
                </span>
              </div>
              {onOpenTls && (
                <button
                  type="button"
                  onClick={onOpenTls}
                  className="font-semibold underline underline-offset-2 whitespace-nowrap"
                >
                  Gerenciar certificado
                </button>
              )}
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-5 items-start">
            {/* HTTP Port */}
            <div className={tlsActive ? 'opacity-70' : ''}>
              <label
                htmlFor="sys-web-port"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Porta HTTP {tlsActive ? '(desativada enquanto HTTPS estiver ativo)' : '(padrão: 80)'}
              </label>
              <input
                id="sys-web-port"
                type="number"
                required
                min={80}
                max={65535}
                value={webPort}
                onChange={(e) => setWebPort(e.target.value)}
                className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
              />
              <div className="mt-2.5 flex flex-wrap gap-1.5">
                {HTTP_PORT_PRESETS.map((preset) => (
                  <button
                    key={preset.port}
                    type="button"
                    onClick={() => setWebPort(String(preset.port))}
                    className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                      Number(webPort) === preset.port
                        ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/50 text-sky-800 dark:text-sky-300'
                        : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                    }`}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
            </div>

            {/* HTTPS Port */}
            <div>
              <label
                htmlFor="sys-https-port"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                Porta HTTPS {tlsActive ? '(ativa — modo exclusivo)' : '(padrão: 443)'}
              </label>
              <input
                id="sys-https-port"
                type="number"
                required
                min={80}
                max={65535}
                value={httpsPort}
                onChange={(e) => setHttpsPort(e.target.value)}
                className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
              />
              <div className="mt-2.5 flex flex-wrap gap-1.5">
                {HTTPS_PORT_PRESETS.map((preset) => (
                  <button
                    key={preset.port}
                    type="button"
                    onClick={() => setHttpsPort(String(preset.port))}
                    className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                      Number(httpsPort) === preset.port
                        ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/50 text-sky-800 dark:text-sky-300'
                        : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                    }`}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-3.5 text-xs text-slate-600 dark:text-slate-400 flex flex-wrap items-center justify-between gap-3">
            <p className="max-w-xl">
              Ao salvar, o SambaGuard grava as portas em <span className="font-mono">/etc/sambaguard/sambaguard.env</span>, atualiza o serviço mDNS (<span className="font-mono">_http._tcp</span> ou <span className="font-mono">_https._tcp</span>) e ajusta automaticamente o firewall UFW.
            </p>
            {onOpenTls && !tlsActive && (
              <button
                type="button"
                onClick={onOpenTls}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
              >
                <ShieldCheck className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                Configurar Certificado HTTPS
              </button>
            )}
          </div>

          {settings?.restartRequired && (
            <div className="rounded-lg border border-amber-200 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/40 p-4 flex flex-wrap items-center justify-between gap-3">
              <div className="text-xs text-amber-900 dark:text-amber-200">
                <div className="font-semibold">
                  Reinício pendente para ativar {targetProtoLabel} na porta {targetPortValue}
                </div>
                <div className="mt-0.5 text-amber-800 dark:text-amber-300">
                  O servidor ainda está respondendo em {settings.activeProtocol.toUpperCase()} na porta {settings.activePort}. Reinicie o serviço para aplicar a troca.
                </div>
              </div>
              <button
                type="button"
                disabled={restarting}
                onClick={() => void handleRestartPanel()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-amber-700 hover:bg-amber-800 disabled:opacity-60 px-3.5 py-2 text-xs font-medium text-white whitespace-nowrap"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                {restarting ? 'Reiniciando...' : `Reiniciar em ${targetProtoLabel} :${targetPortValue}`}
              </button>
            </div>
          )}
        </section>

        <div className="flex items-center justify-end gap-3">
          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center gap-2 rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-60 px-5 py-2.5 text-sm font-medium text-white transition-colors"
          >
            <Save className="h-4 w-4" />
            {saving ? 'Salvando e aplicando...' : 'Salvar configurações do sistema'}
          </button>
        </div>
      </form>

      {/* Link to full multi-OS connection guide */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="h-8 w-8 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 flex items-center justify-center shrink-0">
              <HardDrive className="h-4 w-4" />
            </div>
            <div className="text-xs text-slate-600 dark:text-slate-400 space-y-1">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                Guia de conexão para todos os sistemas
              </h3>
              <p>
                O passo a passo para <strong>Windows, Linux (GNOME/KDE/XFCE/Terminal), macOS, Android, iOS, ChromeOS e Web</strong> usa automaticamente o endereço <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{smbUri}</span> e fica disponível na aba <strong>Ajuda de Conexão</strong> para todos os usuários.
              </p>
            </div>
          </div>

          {onOpenHelp && (
            <button
              type="button"
              onClick={onOpenHelp}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              Abrir Ajuda de Conexão
            </button>
          )}
        </div>
      </section>
    </div>
  );
}
