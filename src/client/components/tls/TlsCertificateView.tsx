import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  ExternalLink,
  FileKey2,
  KeyRound,
  Lock,
  Network,
  RefreshCw,
  RotateCcw,
  Save,
  Settings,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react';
import type { SystemSettings, TlsCertificateInfo } from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import { apiDownloadText, apiRequest, buildReauthPayload } from '../../services/api';

type SetupMode = 'custom' | 'self-signed';

const VALIDITY_OPTIONS = [
  { days: 365, label: '1 ano (365 dias)' },
  { days: 825, label: '2 anos (825 dias — recomendado)' },
  { days: 1825, label: '5 anos (1825 dias)' },
  { days: 3650, label: '10 anos (3650 dias)' },
];

const HTTPS_PORT_PRESETS = [
  { port: 443, label: '443 (padrão)' },
  { port: 8443, label: '8443' },
  { port: 9443, label: '9443' },
];

const HTTP_PORT_PRESETS = [
  { port: 80, label: '80 (padrão)' },
  { port: 8080, label: '8080' },
  { port: 3000, label: '3000' },
];

function isValidPortValue(num: number): boolean {
  return Number.isInteger(num) && (num === 80 || num === 443 || (num >= 1024 && num <= 65535));
}

function formatCertDate(raw: string | null): string {
  if (!raw) return '—';
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return raw;
  return parsed.toLocaleString('pt-BR', {
    dateStyle: 'medium',
    timeStyle: 'short',
  });
}

function formatTargetUrl(protocol: 'http' | 'https', host: string, port: number): string {
  const isDefaultPort =
    (protocol === 'http' && port === 80) || (protocol === 'https' && port === 443);
  return isDefaultPort ? `${protocol}://${host}` : `${protocol}://${host}:${port}`;
}

export function TlsCertificateView({ onOpenSettings }: { onOpenSettings?: () => void }) {
  const { token, user } = useAuth();
  const [tls, setTls] = useState<TlsCertificateInfo | null>(null);
  const [settings, setSettings] = useState<SystemSettings | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<SetupMode>('custom');

  // Custom PEM form
  const [certPem, setCertPem] = useState('');
  const [keyPem, setKeyPem] = useState('');
  const [caPem, setCaPem] = useState('');
  const [uploading, setUploading] = useState(false);

  // Self-signed form
  const [commonName, setCommonName] = useState('');
  const [extraSans, setExtraSans] = useState('');
  const [days, setDays] = useState(825);
  const [generating, setGenerating] = useState(false);

  // Port configuration form (defaults: HTTP 80, HTTPS 443)
  const [httpsPortInput, setHttpsPortInput] = useState('443');
  const [httpPortInput, setHttpPortInput] = useState('80');
  const [savingPorts, setSavingPorts] = useState(false);

  // Remove / restart actions
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [removeReauth, setRemoveReauth] = useState('');
  const [removing, setRemoving] = useState(false);
  const [restarting, setRestarting] = useState(false);
  const [restartScheduledUrl, setRestartScheduledUrl] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'warn' | 'err'; text: string } | null>(null);

  const loadTls = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    try {
      const res = await apiRequest<{ tls: TlsCertificateInfo; settings: SystemSettings }>(
        '/api/system/tls',
        { token }
      );
      setTls(res.tls);
      setSettings(res.settings);
      setHttpsPortInput(String(res.settings.httpsPort ?? 443));
      setHttpPortInput(String(res.settings.webPort ?? 80));
      setCommonName((prev) => prev || `${res.settings.mdnsName || 'sambaguard'}.local`);
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao carregar status do certificado HTTPS.',
      });
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void loadTls();
  }, [loadTls]);

  const handleReadFile = async (
    event: React.ChangeEvent<HTMLInputElement>,
    setter: (value: string) => void
  ) => {
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      const content = await file.text();
      setter(content);
    } catch {
      setNotice({ kind: 'err', text: `Não foi possível ler o arquivo "${file.name}".` });
    }
    event.target.value = '';
  };

  const handleUploadCustom = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || uploading) return;
    setNotice(null);
    setRestartScheduledUrl(null);
    setUploading(true);
    try {
      const res = await apiRequest<{
        tls: TlsCertificateInfo;
        settings: SystemSettings;
        warning?: string;
      }>('/api/system/tls/upload', {
        method: 'POST',
        token,
        body: {
          certPem,
          keyPem,
          caPem: caPem.trim() || undefined,
        },
      });
      setTls(res.tls);
      setSettings(res.settings);
      setCertPem('');
      setKeyPem('');
      setCaPem('');
      setConfirmRemove(false);
      setNotice({
        kind: res.warning ? 'warn' : 'ok',
        text: res.warning
          ? res.warning
          : `Certificado HTTPS instalado e validado! HTTP foi desativado na configuração. Reinicie o serviço para passar a responder exclusivamente em HTTPS na porta ${res.settings.httpsPort}.`,
      });
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Falha ao instalar o certificado HTTPS.',
      });
    } finally {
      setUploading(false);
    }
  };

  const handleGenerateSelfSigned = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || generating) return;
    setNotice(null);
    setRestartScheduledUrl(null);
    setGenerating(true);
    try {
      const res = await apiRequest<{
        tls: TlsCertificateInfo;
        settings: SystemSettings;
        warning?: string;
      }>('/api/system/tls/self-signed', {
        method: 'POST',
        token,
        body: {
          commonName: commonName.trim(),
          extraSans: extraSans.trim(),
          days,
        },
      });
      setTls(res.tls);
      setSettings(res.settings);
      setConfirmRemove(false);
      setNotice({
        kind: res.warning ? 'warn' : 'ok',
        text: res.warning
          ? res.warning
          : `Certificado autoassinado gerado com sucesso! HTTP foi desativado na configuração. Reinicie o serviço para ativar HTTPS exclusivo na porta ${res.settings.httpsPort}.`,
      });
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Falha ao gerar certificado autoassinado.',
      });
    } finally {
      setGenerating(false);
    }
  };

  const handleRemoveTls = async () => {
    if (!token || removing) return;
    if (!removeReauth.trim()) {
      setNotice({
        kind: 'err',
        text: 'Confirme sua senha atual (ou código 2FA) para remover o certificado HTTPS.',
      });
      return;
    }
    setNotice(null);
    setRestartScheduledUrl(null);
    setRemoving(true);
    try {
      const res = await apiRequest<{
        tls: TlsCertificateInfo;
        settings: SystemSettings;
        warning?: string;
      }>('/api/system/tls', {
        method: 'DELETE',
        token,
        body: buildReauthPayload(removeReauth, user?.twoFactorEnabled),
      });
      setTls(res.tls);
      setSettings(res.settings);
      setConfirmRemove(false);
      setRemoveReauth('');
      setNotice({
        kind: res.warning ? 'warn' : 'ok',
        text: res.warning
          ? res.warning
          : `Certificado removido. Reinicie o serviço para voltar a aceitar HTTP na porta ${res.settings.webPort}.`,
      });
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Falha ao remover certificado HTTPS.',
      });
    } finally {
      setRemoving(false);
    }
  };

  const handleDownloadCert = async () => {
    if (!token) return;
    try {
      await apiDownloadText('/api/system/tls/certificate', token, 'sambaguard.crt');
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Não foi possível baixar o certificado.',
      });
    }
  };

  const handleSavePorts = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || savingPorts || !settings) return;
    setNotice(null);
    setRestartScheduledUrl(null);

    const numericHttpsPort = Number(httpsPortInput);
    if (!isValidPortValue(numericHttpsPort)) {
      setNotice({
        kind: 'err',
        text: 'A porta HTTPS deve ser 443, 80 ou um número entre 1024 e 65535.',
      });
      return;
    }

    const numericHttpPort = Number(httpPortInput);
    if (!isValidPortValue(numericHttpPort)) {
      setNotice({
        kind: 'err',
        text: 'A porta HTTP deve ser 80, 443 ou um número entre 1024 e 65535.',
      });
      return;
    }

    setSavingPorts(true);
    try {
      const res = await apiRequest<{ settings: SystemSettings; warning?: string }>(
        '/api/system/settings',
        {
          method: 'PUT',
          token,
          body: {
            mdnsName: settings.mdnsName || 'sambaguard',
            webPort: numericHttpPort,
            httpsPort: numericHttpsPort,
          },
        }
      );
      setSettings(res.settings);
      setHttpsPortInput(String(res.settings.httpsPort));
      setHttpPortInput(String(res.settings.webPort));
      const activeProto = res.settings.tlsEnabled ? 'HTTPS' : 'HTTP';
      const activePortNum = res.settings.tlsEnabled
        ? res.settings.httpsPort
        : res.settings.webPort;
      setNotice({
        kind: res.warning ? 'warn' : 'ok',
        text: res.warning
          ? res.warning
          : res.settings.restartRequired
            ? `Portas salvas (HTTPS ${res.settings.httpsPort} / HTTP ${res.settings.webPort}). Reinicie o serviço para passar a responder em ${activeProto} na porta ${activePortNum}.`
            : `Portas atualizadas com sucesso: HTTPS ${res.settings.httpsPort} e HTTP ${res.settings.webPort}.`,
      });
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao salvar portas do servidor.',
      });
    } finally {
      setSavingPorts(false);
    }
  };

  const handleRestartService = async () => {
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
      const targetUrl = formatTargetUrl(res.targetProtocol, currentHost, res.targetPort);

      if (res.warning) {
        setNotice({ kind: 'warn', text: res.warning });
      } else {
        setRestartScheduledUrl(targetUrl);
        setNotice({
          kind: 'ok',
          text:
            res.targetProtocol === 'https'
              ? `Reinício agendado! O acesso HTTP será encerrado e o painel passará a responder somente via HTTPS na porta ${res.targetPort}.`
              : `Reinício agendado! O painel voltará a responder via HTTP na porta ${res.targetPort}.`,
        });
      }
    } catch (err) {
      setNotice({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao solicitar reinício do serviço.',
      });
    } finally {
      setRestarting(false);
    }
  };

  if (loading && !tls) {
    return (
      <div className="space-y-6 max-w-4xl">
        <div className="h-36 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 animate-pulse" />
        <div className="h-72 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 animate-pulse" />
      </div>
    );
  }

  const targetProtocol: 'http' | 'https' = tls?.enabled ? 'https' : 'http';
  const targetPort = tls?.enabled ? (settings?.httpsPort ?? 443) : (settings?.webPort ?? 80);
  const hostPreview = `${settings?.mdnsName || 'sambaguard'}.local`;
  const targetAddressPreview = formatTargetUrl(targetProtocol, hostPreview, targetPort);

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900 dark:text-white">
            Certificado HTTPS (TLS)
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Instale um certificado próprio (PEM) ou gere um certificado autoassinado. Assim que um certificado HTTPS é ativado, o protocolo HTTP é desativado automaticamente.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {onOpenSettings && (
            <button
              type="button"
              onClick={onOpenSettings}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <Settings className="h-3.5 w-3.5" />
              Configurações mDNS
            </button>
          )}
          <button
            type="button"
            onClick={() => void loadTls()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Recarregar
          </button>
        </div>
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
            <div className="font-semibold">Serviço reiniciando no novo protocolo</div>
            <div className="text-xs mt-0.5 text-sky-700 dark:text-sky-300">
              Aguarde 2 a 3 segundos e abra o endereço abaixo:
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

      {/* Current Protocol & Certificate Status */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div
              className={`h-10 w-10 rounded-lg flex items-center justify-center shrink-0 ${
                tls?.enabled
                  ? 'bg-emerald-100 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-400'
                  : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300'
              }`}
            >
              {tls?.enabled ? <ShieldCheck className="h-5 w-5" /> : <Lock className="h-5 w-5" />}
            </div>
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                {tls?.enabled
                  ? 'HTTPS configurado — HTTP desativado'
                  : 'HTTPS desativado — operando em HTTP'}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {tls?.enabled
                  ? `O painel está configurado para aceitar conexões somente via HTTPS na porta ${settings?.httpsPort ?? 443} (com HSTS ativo) e sem escutar na porta HTTP ${settings?.webPort ?? 80}.`
                  : `Nenhum certificado HTTPS instalado. O painel aceita conexões via HTTP na porta ${settings?.webPort ?? 80}.`}
              </p>
            </div>
          </div>

          <div className="text-right text-xs font-mono text-slate-500 dark:text-slate-400 space-y-0.5">
            <div>
              Em execução agora:{' '}
              <strong className="text-slate-900 dark:text-white">
                {settings?.activeProtocol.toUpperCase()} :{settings?.activePort}
              </strong>
            </div>
            <div>
              Endereço configurado:{' '}
              <strong className="text-slate-900 dark:text-white">{targetAddressPreview}</strong>
            </div>
          </div>
        </div>

        {settings?.restartRequired && (
          <div className="rounded-lg border border-amber-200 dark:border-amber-900 bg-amber-50 dark:bg-amber-950/40 p-4 flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-amber-900 dark:text-amber-200 max-w-2xl">
              <div className="font-semibold">
                {tls?.enabled
                  ? `Reinício pendente para ativar HTTPS exclusivo na porta ${settings.httpsPort} e encerrar HTTP`
                  : `Reinício pendente para aplicar ${targetProtocol.toUpperCase()} na porta ${targetPort}`}
              </div>
              <div className="mt-0.5 text-amber-800 dark:text-amber-300">
                {settings.mode === 'sandbox'
                  ? 'No ambiente de pré-visualização, o servidor continua na porta HTTP 3000 para manter o preview acessível. No servidor Linux (.deb), o reinício ativa HTTPS exclusivo e fecha a porta HTTP.'
                  : `O serviço ainda está ativo em ${settings.activeProtocol.toUpperCase()} na porta ${settings.activePort}. Clique ao lado para reiniciar agora.`}
              </div>
            </div>
            <button
              type="button"
              disabled={restarting}
              onClick={() => void handleRestartService()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-amber-700 hover:bg-amber-800 disabled:opacity-60 px-3.5 py-2 text-xs font-medium text-white whitespace-nowrap"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              {restarting ? 'Reiniciando...' : 'Reiniciar serviço agora'}
            </button>
          </div>
        )}

        {/* Installed Certificate Metadata */}
        {tls?.hasFiles && (
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-200">
                <FileKey2 className="h-4 w-4 text-sky-600 dark:text-sky-400" />
                <span>
                  Certificado instalado ({tls.mode === 'self-signed' ? 'Autoassinado' : 'Personalizado'})
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleDownloadCert()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <Download className="h-3.5 w-3.5" />
                  Baixar certificado (.crt)
                </button>
                {!confirmRemove ? (
                  <button
                    type="button"
                    onClick={() => {
                      setConfirmRemove(true);
                      setRemoveReauth('');
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-red-200 dark:border-red-900/70 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Remover e reativar HTTP
                  </button>
                ) : (
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="relative">
                      <KeyRound className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        type="password"
                        autoComplete="current-password"
                        value={removeReauth}
                        onChange={(e) => setRemoveReauth(e.target.value)}
                        placeholder={
                          user?.twoFactorEnabled ? 'Senha atual ou código 2FA' : 'Sua senha atual'
                        }
                        aria-label="Confirme sua senha atual ou código 2FA"
                        className="w-52 rounded-lg border border-red-300 dark:border-red-800 bg-white dark:bg-slate-900 pl-8 pr-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                      />
                    </div>
                    <button
                      type="button"
                      disabled={removing || !removeReauth.trim()}
                      onClick={() => void handleRemoveTls()}
                      className="rounded-lg bg-red-600 hover:bg-red-700 disabled:opacity-60 px-3 py-1.5 text-xs font-medium text-white"
                    >
                      {removing ? 'Removendo...' : 'Confirmar remoção'}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setConfirmRemove(false);
                        setRemoveReauth('');
                      }}
                      className="rounded-lg border border-slate-300 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300"
                    >
                      Cancelar
                    </button>
                  </div>
                )}
              </div>
            </div>

            <dl className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Nome Comum (CN)</dt>
                <dd className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-slate-100 break-all">
                  {tls.commonName || '—'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Emissor</dt>
                <dd className="mt-0.5 font-mono text-slate-800 dark:text-slate-200 break-all">
                  {tls.issuer || '—'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Válido de</dt>
                <dd className="mt-0.5 text-slate-800 dark:text-slate-200">
                  {formatCertDate(tls.validFrom)}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Válido até</dt>
                <dd className="mt-0.5 text-slate-800 dark:text-slate-200">
                  {formatCertDate(tls.validTo)}
                </dd>
              </div>
              {tls.subjectAltName && (
                <div className="md:col-span-2">
                  <dt className="text-slate-500 dark:text-slate-400">
                    Nomes alternativos (SAN)
                  </dt>
                  <dd className="mt-0.5 font-mono text-[11px] text-slate-700 dark:text-slate-300 break-all">
                    {tls.subjectAltName}
                  </dd>
                </div>
              )}
              {tls.fingerprint256 && (
                <div className="md:col-span-2">
                  <dt className="text-slate-500 dark:text-slate-400">Impressão digital SHA-256</dt>
                  <dd className="mt-0.5 font-mono text-[11px] text-slate-700 dark:text-slate-300 break-all">
                    {tls.fingerprint256}
                  </dd>
                </div>
              )}
            </dl>
          </div>
        )}
      </section>

      {/* Port Configuration Section (Defaults: HTTP 80, HTTPS 443) */}
      <form
        onSubmit={handleSavePorts}
        className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-5"
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="h-9 w-9 rounded-lg bg-sky-100 dark:bg-sky-950/70 text-sky-700 dark:text-sky-400 flex items-center justify-center shrink-0">
              <Network className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                Portas do Servidor (HTTPS e HTTP)
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Escolha a porta de acesso do painel. O padrão é <strong>HTTPS na porta 443</strong>{' '}
                e <strong>HTTP na porta 80</strong> (desativada automaticamente quando o HTTPS está
                ativo).
              </p>
            </div>
          </div>

          {(Number(httpsPortInput) !== 443 || Number(httpPortInput) !== 80) && (
            <button
              type="button"
              onClick={() => {
                setHttpsPortInput('443');
                setHttpPortInput('80');
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              Restaurar padrão (443 / 80)
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-5 items-start">
          {/* HTTPS Port */}
          <div>
            <label
              htmlFor="tls-https-port"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Porta HTTPS {tls?.enabled ? '(ativa — modo exclusivo)' : '(padrão: 443)'}
            </label>
            <input
              id="tls-https-port"
              type="number"
              required
              min={80}
              max={65535}
              value={httpsPortInput}
              onChange={(e) => setHttpsPortInput(e.target.value)}
              className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
            />
            <div className="mt-2.5 flex flex-wrap gap-1.5">
              {HTTPS_PORT_PRESETS.map((preset) => (
                <button
                  key={preset.port}
                  type="button"
                  onClick={() => setHttpsPortInput(String(preset.port))}
                  className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                    Number(httpsPortInput) === preset.port
                      ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/50 text-sky-800 dark:text-sky-300'
                      : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                  }`}
                >
                  {preset.label}
                </button>
              ))}
            </div>
            <p className="mt-2 text-[11px] font-mono text-slate-500 dark:text-slate-400">
              Endereço HTTPS:{' '}
              <strong className="text-slate-700 dark:text-slate-200">
                {formatTargetUrl(
                  'https',
                  hostPreview,
                  isValidPortValue(Number(httpsPortInput)) ? Number(httpsPortInput) : 443
                )}
              </strong>
            </p>
          </div>

          {/* HTTP Port */}
          <div className={tls?.enabled ? 'opacity-75' : ''}>
            <label
              htmlFor="tls-http-port"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              Porta HTTP{' '}
              {tls?.enabled ? '(desativada com HTTPS ativo · padrão: 80)' : '(padrão: 80)'}
            </label>
            <input
              id="tls-http-port"
              type="number"
              required
              min={80}
              max={65535}
              value={httpPortInput}
              onChange={(e) => setHttpPortInput(e.target.value)}
              className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
            />
            <div className="mt-2.5 flex flex-wrap gap-1.5">
              {HTTP_PORT_PRESETS.map((preset) => (
                <button
                  key={preset.port}
                  type="button"
                  onClick={() => setHttpPortInput(String(preset.port))}
                  className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                    Number(httpPortInput) === preset.port
                      ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/50 text-sky-800 dark:text-sky-300'
                      : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                  }`}
                >
                  {preset.label}
                </button>
              ))}
            </div>
            <p className="mt-2 text-[11px] font-mono text-slate-500 dark:text-slate-400">
              Endereço HTTP:{' '}
              <strong className="text-slate-700 dark:text-slate-200">
                {formatTargetUrl(
                  'http',
                  hostPreview,
                  isValidPortValue(Number(httpPortInput)) ? Number(httpPortInput) : 80
                )}
              </strong>
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-slate-100 dark:border-slate-800">
          <p className="text-[11px] text-slate-500 dark:text-slate-400 max-w-xl">
            Portas válidas: <strong>80</strong>, <strong>443</strong> ou entre{' '}
            <span className="font-mono">1024</span> e <span className="font-mono">65535</span>. O
            serviço atualiza o firewall UFW e o anúncio mDNS automaticamente ao salvar.
          </p>
          <button
            type="submit"
            disabled={savingPorts}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-60 px-4 py-2 text-xs font-medium text-white transition-colors whitespace-nowrap"
          >
            <Save className="h-3.5 w-3.5" />
            {savingPorts ? 'Salvando portas...' : 'Salvar portas'}
          </button>
        </div>
      </form>

      {/* Install Custom PEM or Generate Self-Signed */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 px-4 pt-3 flex gap-2">
          <button
            type="button"
            onClick={() => setActiveTab('custom')}
            className={`inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold border-b-2 transition-colors ${
              activeTab === 'custom'
                ? 'border-sky-600 text-sky-700 dark:text-sky-400'
                : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Upload className="h-3.5 w-3.5" />
            Enviar certificado próprio (PEM)
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('self-signed')}
            className={`inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold border-b-2 transition-colors ${
              activeTab === 'self-signed'
                ? 'border-sky-600 text-sky-700 dark:text-sky-400'
                : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            <Sparkles className="h-3.5 w-3.5" />
            Gerar certificado autoassinado
          </button>
        </div>

        <div className="p-6">
          {activeTab === 'custom' ? (
            <form onSubmit={handleUploadCustom} className="space-y-5">
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Envie ou cole o certificado público (ex.: Let's Encrypt, CA interna da empresa ou certificado comercial) e a respectiva chave privada em formato PEM. A chave privada fica armazenada com permissão restrita (<span className="font-mono">0600</span>) apenas no servidor e nunca é exibida novamente.
              </p>

              {/* Public Certificate */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <label
                    htmlFor="tls-cert-pem"
                    className="text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Certificado público (fullchain.pem / server.crt) *
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800">
                    <Upload className="h-3 w-3" />
                    Carregar arquivo
                    <input
                      type="file"
                      accept=".crt,.pem,.cer,text/plain"
                      onChange={(e) => void handleReadFile(e, setCertPem)}
                      className="sr-only"
                    />
                  </label>
                </div>
                <textarea
                  id="tls-cert-pem"
                  required
                  rows={5}
                  value={certPem}
                  onChange={(e) => setCertPem(e.target.value)}
                  placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
                  className="block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                />
              </div>

              {/* Private Key */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <label
                    htmlFor="tls-key-pem"
                    className="text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Chave privada (privkey.pem / server.key) *
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800">
                    <Upload className="h-3 w-3" />
                    Carregar arquivo
                    <input
                      type="file"
                      accept=".key,.pem,text/plain"
                      onChange={(e) => void handleReadFile(e, setKeyPem)}
                      className="sr-only"
                    />
                  </label>
                </div>
                <textarea
                  id="tls-key-pem"
                  required
                  rows={5}
                  value={keyPem}
                  onChange={(e) => setKeyPem(e.target.value)}
                  placeholder="-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----"
                  className="block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                />
              </div>

              {/* Optional CA Chain */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <label
                    htmlFor="tls-ca-pem"
                    className="text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Cadeia CA intermediária (opcional)
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800">
                    <Upload className="h-3 w-3" />
                    Carregar arquivo
                    <input
                      type="file"
                      accept=".crt,.pem,.cer,text/plain"
                      onChange={(e) => void handleReadFile(e, setCaPem)}
                      className="sr-only"
                    />
                  </label>
                </div>
                <textarea
                  id="tls-ca-pem"
                  rows={3}
                  value={caPem}
                  onChange={(e) => setCaPem(e.target.value)}
                  placeholder="Opcional se o certificado acima já contiver a cadeia completa (fullchain.pem)."
                  className="block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                />
              </div>

              <div className="flex items-center justify-end pt-2 border-t border-slate-100 dark:border-slate-800">
                <button
                  type="submit"
                  disabled={uploading}
                  className="inline-flex items-center gap-2 rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-60 px-5 py-2.5 text-sm font-medium text-white transition-colors"
                >
                  <ShieldCheck className="h-4 w-4" />
                  {uploading
                    ? 'Validando e instalando...'
                    : 'Validar e ativar HTTPS (desativar HTTP)'}
                </button>
              </div>
            </form>
          ) : (
            <form onSubmit={handleGenerateSelfSigned} className="space-y-5">
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Gera localmente uma chave RSA 2048 bits e um certificado X.509 SHA-256 incluindo automaticamente o endereço mDNS (<span className="font-mono">{hostPreview}</span>), <span className="font-mono">localhost</span> e os IPs locais do servidor como SANs. Ideal para redes internas — você pode baixar o arquivo <span className="font-mono">.crt</span> depois para confiar nele nos navegadores da empresa.
              </p>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label
                    htmlFor="tls-self-cn"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Nome principal do servidor (Common Name) *
                  </label>
                  <input
                    id="tls-self-cn"
                    type="text"
                    required
                    value={commonName}
                    onChange={(e) => setCommonName(e.target.value)}
                    placeholder="sambaguard.local"
                    className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                  />
                </div>

                <div>
                  <label
                    htmlFor="tls-self-days"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Validade do certificado
                  </label>
                  <select
                    id="tls-self-days"
                    value={days}
                    onChange={(e) => setDays(Number(e.target.value))}
                    className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                  >
                    {VALIDITY_OPTIONS.map((opt) => (
                      <option key={opt.days} value={opt.days}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label
                  htmlFor="tls-self-sans"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Domínios ou IPs adicionais (SAN — opcional)
                </label>
                <input
                  id="tls-self-sans"
                  type="text"
                  value={extraSans}
                  onChange={(e) => setExtraSans(e.target.value)}
                  placeholder="ex.: arquivos.empresa.lan, 192.168.1.50"
                  className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
                />
                <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  Separe múltiplos domínios ou IPs por vírgula. Os IPs locais da rede e <span className="font-mono">{hostPreview}</span> já são incluídos automaticamente.
                </p>
              </div>

              <div className="flex items-center justify-end pt-2 border-t border-slate-100 dark:border-slate-800">
                <button
                  type="submit"
                  disabled={generating}
                  className="inline-flex items-center gap-2 rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-60 px-5 py-2.5 text-sm font-medium text-white transition-colors"
                >
                  <Sparkles className="h-4 w-4" />
                  {generating
                    ? 'Gerando certificado...'
                    : 'Gerar autoassinado e ativar HTTPS (desativar HTTP)'}
                </button>
              </div>
            </form>
          )}
        </div>
      </section>
    </div>
  );
}
