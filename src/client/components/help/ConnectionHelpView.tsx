import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  FolderDown,
  Globe,
  HelpCircle,
  Laptop,
  Monitor,
  RefreshCw,
  Smartphone,
  Terminal,
} from 'lucide-react';
import type { ConnectionGuideInfo } from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import { apiRequest } from '../../services/api';
import { copyTextToClipboard } from '../../utils/clipboard';

type PlatformId =
  | 'windows'
  | 'linux-gnome'
  | 'linux-kde'
  | 'linux-other'
  | 'linux-cli'
  | 'macos'
  | 'android'
  | 'ios'
  | 'chromeos'
  | 'web';

interface PlatformTab {
  id: PlatformId;
  label: string;
  group: 'Computadores' | 'Celulares e Tablets' | 'Navegador';
  icon: React.ComponentType<{ className?: string }>;
}

const PLATFORM_TABS: PlatformTab[] = [
  { id: 'windows', label: 'Windows 10 / 11', group: 'Computadores', icon: Monitor },
  { id: 'linux-gnome', label: 'Linux (GNOME)', group: 'Computadores', icon: Laptop },
  { id: 'linux-kde', label: 'Linux (KDE)', group: 'Computadores', icon: Laptop },
  { id: 'linux-other', label: 'Linux (Mint / XFCE)', group: 'Computadores', icon: Laptop },
  { id: 'linux-cli', label: 'Linux (Terminal)', group: 'Computadores', icon: Terminal },
  { id: 'macos', label: 'macOS (Finder)', group: 'Computadores', icon: Laptop },
  { id: 'chromeos', label: 'ChromeOS', group: 'Computadores', icon: Laptop },
  { id: 'android', label: 'Android', group: 'Celulares e Tablets', icon: Smartphone },
  { id: 'ios', label: 'iOS / iPadOS', group: 'Celulares e Tablets', icon: Smartphone },
  { id: 'web', label: 'Navegador Web', group: 'Navegador', icon: Globe },
];

function detectInitialPlatform(): PlatformId {
  if (typeof navigator === 'undefined') return 'windows';
  const ua = navigator.userAgent.toLowerCase();
  if (/iphone|ipad|ipod/.test(ua)) return 'ios';
  if (/android/.test(ua)) return 'android';
  if (/cros/.test(ua)) return 'chromeos';
  if (/mac os x|macintosh/.test(ua)) return 'macos';
  if (/linux/.test(ua)) return 'linux-gnome';
  return 'windows';
}

function CopySnippet({
  id,
  label,
  value,
  copiedKey,
  failedKey,
  onCopy,
}: {
  id: string;
  label: string;
  value: string;
  copiedKey: string | null;
  failedKey?: string | null;
  onCopy: (key: string, val: string) => void;
}) {
  const copied = copiedKey === id;
  const failed = failedKey === id;
  return (
    <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/70 px-3.5 py-2.5 flex items-center justify-between gap-3">
      <div className="min-w-0">
        <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">{label}</div>
        <div className="mt-0.5 font-mono text-xs sm:text-sm font-semibold text-slate-900 dark:text-slate-100 break-all select-all">
          {value}
        </div>
      </div>
      <button
        type="button"
        onClick={() => onCopy(id, value)}
        className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0 whitespace-nowrap"
      >
        {copied ? (
          <>
            <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
            Copiado
          </>
        ) : failed ? (
          <>
            <AlertTriangle className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />
            Selecione
          </>
        ) : (
          <>
            <Copy className="h-3.5 w-3.5" />
            Copiar
          </>
        )}
      </button>
    </div>
  );
}

export function ConnectionHelpView({
  onOpenWebFiles,
}: {
  onOpenWebFiles?: (shareId?: string) => void;
}) {
  const { token, user, hasPermission } = useAuth();
  const [info, setInfo] = useState<ConnectionGuideInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [platform, setPlatform] = useState<PlatformId>(detectInitialPlatform);
  const [selectedHost, setSelectedHost] = useState<string>('');
  const [selectedShareName, setSelectedShareName] = useState<string>('');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [copyFailedKey, setCopyFailedKey] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  const loadInfo = useCallback(async () => {
    if (!token) return;
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<{ info: ConnectionGuideInfo }>('/api/system/connection-info', {
        token,
      });
      setInfo(res.info);
      setSelectedHost((prev) => prev || res.info.mdnsHost);
      setSelectedShareName((prev) => {
        if (prev && res.info.shares.some((s) => s.name === prev)) return prev;
        return res.info.shares[0]?.name ?? '';
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro ao carregar dados de conexão.');
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    void loadInfo();
  }, [loadInfo]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopy = (key: string, text: string) => {
    void copyTextToClipboard(text).then((ok) => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      if (ok) {
        setCopyFailedKey(null);
        setCopiedKey(key);
      } else {
        setCopiedKey(null);
        setCopyFailedKey(key);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedKey(null);
        setCopyFailedKey(null);
        copyTimerRef.current = null;
      }, 2200);
    });
  };

  const hostOptions = useMemo(() => {
    if (!info) return [];
    const options: Array<{ value: string; label: string }> = [
      { value: info.mdnsHost, label: `${info.mdnsHost} (mDNS — recomendado)` },
    ];
    for (const ip of info.serverLanIps) {
      options.push({ value: ip, label: `${ip} (IP da rede local)` });
    }
    const browserHost = typeof window !== 'undefined' ? window.location.hostname : '';
    if (
      browserHost &&
      browserHost !== 'localhost' &&
      browserHost !== '127.0.0.1' &&
      !options.some((o) => o.value === browserHost)
    ) {
      options.push({ value: browserHost, label: `${browserHost} (endereço atual)` });
    }
    return options;
  }, [info]);

  const activeHost = selectedHost || info?.mdnsHost || 'sambaguard.local';
  const username = info?.username || user?.username || 'seu.usuario';
  const workgroup = info?.workgroup || 'WORKGROUP';
  const shareSegment = selectedShareName ? `/${selectedShareName}` : '';
  const winShareSegment = selectedShareName ? `\\${selectedShareName}` : '';
  const shareNameForCmd = selectedShareName || 'compartilhamento';

  const smbUri = `smb://${activeHost}${shareSegment}`;
  const smbRootUri = `smb://${activeHost}`;
  const uncPath = `\\\\${activeHost}${winShareSegment}`;
  const uncSharePath = `\\\\${activeHost}\\${shareNameForCmd}`;
  const domainUser = `${workgroup}\\${username}`;
  const safeMountFolder = shareNameForCmd.replace(/[^a-zA-Z0-9._-]/g, '_') || 'compartilhamento';
  const safeCredUser = username.replace(/[^a-zA-Z0-9._-]/g, '_') || 'usuario';
  const fstabSharePath = `//${activeHost}/${shareNameForCmd.replace(/ /g, '\\040')}`;
  const fstabMountPoint = `/mnt/${safeMountFolder}`;
  const fstabCredFile = `/etc/smbcredentials-${safeCredUser}`;
  const fstabLine = `${fstabSharePath} ${fstabMountPoint} cifs credentials=${fstabCredFile},vers=3.0,uid=1000,gid=1000,iocharset=utf8,_netdev,nofail,x-systemd.automount 0 0`;
  const fstabPrepCmd = `sudo mkdir -p ${fstabMountPoint} && printf 'username=%s\\npassword=SUA_SENHA\\ndomain=%s\\n' '${username}' '${workgroup}' | sudo tee ${fstabCredFile} >/dev/null && sudo chmod 600 ${fstabCredFile}`;
  const fstabApplyCmd = 'sudo systemctl daemon-reload && sudo mount -a';
  const webUrl =
    typeof window !== 'undefined'
      ? window.location.origin
      : info?.tlsEnabled
        ? info.httpsPort === 443
          ? `https://${activeHost}`
          : `https://${activeHost}:${info.httpsPort}`
        : (info?.webPort ?? 80) === 80
          ? `http://${activeHost}`
          : `http://${activeHost}:${info?.webPort ?? 80}`;

  if (loading && !info) {
    return (
      <div className="space-y-6">
        <div className="h-32 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 animate-pulse" />
        <div className="h-72 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 animate-pulse" />
      </div>
    );
  }

  return (
    <div className="space-y-6 max-w-5xl">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900 dark:text-white">
            Como conectar às pastas compartilhadas
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Passo a passo completo para Windows, Linux, macOS, Android, iOS, ChromeOS e navegador Web com os endereços prontos para copiar.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadInfo()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Atualizar endereços
        </button>
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/40 px-4 py-3 text-sm text-red-700 dark:text-red-300"
        >
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {/* Personal Connection Context Bar */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label
              htmlFor="help-host-select"
              className="block text-xs font-medium text-slate-600 dark:text-slate-400"
            >
              Endereço do servidor
            </label>
            <select
              id="help-host-select"
              value={activeHost}
              onChange={(e) => setSelectedHost(e.target.value)}
              className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
            >
              {hostOptions.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="help-share-select"
              className="block text-xs font-medium text-slate-600 dark:text-slate-400"
            >
              Pasta compartilhada
            </label>
            <select
              id="help-share-select"
              value={selectedShareName}
              onChange={(e) => setSelectedShareName(e.target.value)}
              className="mt-1.5 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs text-slate-900 dark:text-slate-100 focus:border-sky-600 focus:outline-none focus:ring-2 focus:ring-sky-600/20"
            >
              <option value="">Todas as pastas (raiz do servidor)</option>
              {info?.shares.map((s) => (
                <option key={s.id} value={s.name}>
                  {s.name} ({s.access === 'write' ? 'Leitura e escrita' : 'Somente leitura'})
                </option>
              ))}
            </select>
          </div>

          <div>
            <div className="text-xs font-medium text-slate-600 dark:text-slate-400">
              Suas credenciais SMB
            </div>
            <div className="mt-1.5 flex items-center justify-between gap-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/70 px-3 py-2">
              <div className="min-w-0 text-xs">
                <span className="text-slate-500 dark:text-slate-400">Login: </span>
                <span className="font-mono font-semibold text-slate-900 dark:text-white">
                  {username}
                </span>
                <span className="text-slate-400 mx-1.5">·</span>
                <span className="text-slate-500 dark:text-slate-400">Grupo: </span>
                <span className="font-mono text-slate-700 dark:text-slate-300">{workgroup}</span>
              </div>
              <button
                type="button"
                onClick={() => handleCopy('login-user', username)}
                className="text-xs font-medium text-sky-700 dark:text-sky-400 hover:underline shrink-0"
              >
                {copiedKey === 'login-user'
                  ? 'Copiado'
                  : copyFailedKey === 'login-user'
                    ? 'Selecione'
                    : 'Copiar'}
              </button>
            </div>
          </div>
        </div>

        {info && info.shares.length > 0 && (
          <div className="mt-4 pt-3.5 border-t border-slate-100 dark:border-slate-800 flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <span className="font-medium text-slate-700 dark:text-slate-300">
              Pastas liberadas para você ({info.shares.length}):
            </span>
            {info.shares.map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => setSelectedShareName(s.name)}
                className={`rounded-md border px-2 py-0.5 font-mono text-[11px] transition-colors ${
                  selectedShareName === s.name
                    ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/60 text-sky-800 dark:text-sky-300 font-semibold'
                    : 'border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                }`}
              >
                {s.name}
              </button>
            ))}
          </div>
        )}
      </section>

      {/* Platform Switcher */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
        <div className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 p-3">
          <div className="text-[11px] font-medium uppercase tracking-wider text-slate-500 dark:text-slate-400 px-1 mb-2">
            Escolha o sistema do dispositivo que vai acessar os arquivos
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-1.5">
            {PLATFORM_TABS.map((tab) => {
              const Icon = tab.icon;
              const active = platform === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setPlatform(tab.id)}
                  className={`flex items-center gap-2 rounded-lg px-3 py-2 text-xs font-medium text-left transition-colors ${
                    active
                      ? 'bg-sky-700 text-white shadow-xs'
                      : 'bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5 shrink-0" />
                  <span className="truncate">{tab.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Platform Instructions Content */}
        <div className="p-6 space-y-5">
          {platform === 'windows' && (
            <>
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  Windows 10 e Windows 11
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Funciona nativamente pelo Explorador de Arquivos (protocolo SMB3).
                </p>
              </div>

              <CopySnippet
                id="win-unc"
                label="Endereço de rede (Explorador de Arquivos)"
                value={uncPath}
                copiedKey={copiedKey}
                failedKey={copyFailedKey}
                onCopy={handleCopy}
              />

              <div className="space-y-2.5 text-sm text-slate-700 dark:text-slate-300">
                <div className="font-semibold text-slate-900 dark:text-white text-xs uppercase tracking-wider">
                  Opção 1 — Acesso rápido pelo Explorador de Arquivos
                </div>
                <ol className="list-decimal list-inside space-y-1.5 text-sm">
                  <li>
                    Pressione <kbd className="rounded border border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-xs">Win + R</kbd> ou abra o <strong>Explorador de Arquivos</strong> e clique na barra de endereço.
                  </li>
                  <li>
                    Cole o endereço <span className="font-mono font-semibold">{uncPath}</span> e pressione <strong>Enter</strong>.
                  </li>
                  <li>
                    Quando o Windows pedir credenciais, digite o usuário <span className="font-mono font-semibold">{username}</span> (ou <span className="font-mono">{domainUser}</span>) e sua senha. Marque <strong>Lembrar minhas credenciais</strong> se desejar.
                  </li>
                </ol>
              </div>

              <div className="space-y-2.5 text-sm text-slate-700 dark:text-slate-300 pt-2 border-t border-slate-100 dark:border-slate-800">
                <div className="font-semibold text-slate-900 dark:text-white text-xs uppercase tracking-wider">
                  Opção 2 — Fixar como unidade de disco (ex.: Z:)
                </div>
                <ol className="list-decimal list-inside space-y-1.5 text-sm">
                  <li>
                    Abra <strong>Este Computador</strong> → clique em <strong>Mapear unidade de rede</strong>.
                  </li>
                  <li>
                    Escolha uma letra (ex.: <span className="font-mono font-semibold">Z:</span>), informe <span className="font-mono font-semibold">{uncSharePath}</span> e marque <strong>Conectar usando credenciais diferentes</strong>.
                  </li>
                </ol>
                <CopySnippet
                  id="win-netuse"
                  label="Comando opcional (Prompt de Comando ou PowerShell)"
                  value={`net use Z: ${uncSharePath} /user:${domainUser} /persistent:yes`}
                  copiedKey={copiedKey}
                  failedKey={copyFailedKey}
                  onCopy={handleCopy}
                />
              </div>
            </>
          )}

          {platform === 'linux-gnome' && (
            <>
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  Linux — GNOME Arquivos / Nautilus (Ubuntu, Debian, Fedora, Pop!_OS)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Integração nativa via GVFS/SMB com suporte a descoberta mDNS.
                </p>
              </div>

              <CopySnippet
                id="gnome-smb"
                label="Endereço SMB para o Nautilus"
                value={smbUri}
                copiedKey={copiedKey}
                failedKey={copyFailedKey}
                onCopy={handleCopy}
              />

              <ol className="list-decimal list-inside space-y-2 text-sm text-slate-700 dark:text-slate-300">
                <li>
                  Abra o gerenciador <strong>Arquivos (Nautilus)</strong>.
                </li>
                <li>
                  Na barra lateral esquerda, clique em <strong>Outras Localizações</strong> (ou pressione <kbd className="rounded border border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-xs">Ctrl + L</kbd>).
                </li>
                <li>
                  Em <strong>Conectar ao servidor</strong>, cole <span className="font-mono font-semibold">{smbUri}</span> e clique em <strong>Conectar</strong>.
                </li>
                <li>
                  Selecione <strong>Usuário registrado</strong>, preencha:
                  <ul className="list-disc list-inside ml-5 mt-1 space-y-1 text-xs text-slate-600 dark:text-slate-400">
                    <li><strong>Nome de usuário:</strong> <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{username}</span></li>
                    <li><strong>Domínio:</strong> <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">{workgroup}</span></li>
                    <li><strong>Senha:</strong> sua senha cadastrada no SambaGuard</li>
                  </ul>
                </li>
                <li>
                  Opcional: clique com o botão direito na pasta montada e escolha <strong>Adicionar aos favoritos</strong> para abrir com um clique depois.
                </li>
              </ol>
            </>
          )}

          {platform === 'linux-kde' && (
            <>
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  Linux — KDE Plasma / Dolphin (Kubuntu, Fedora KDE, Arch, openSUSE)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Suporte nativo via KIO SMB integrado ao Dolphin.
                </p>
              </div>

              <CopySnippet
                id="kde-smb"
                label="Endereço SMB para o Dolphin"
                value={smbUri}
                copiedKey={copiedKey}
                failedKey={copyFailedKey}
                onCopy={handleCopy}
              />

              <ol className="list-decimal list-inside space-y-2 text-sm text-slate-700 dark:text-slate-300">
                <li>
                  Abra o <strong>Dolphin</strong> e pressione <kbd className="rounded border border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-xs">Ctrl + L</kbd> para focar na barra de endereço.
                </li>
                <li>
                  Cole <span className="font-mono font-semibold">{smbUri}</span> e pressione <strong>Enter</strong>.
                </li>
                <li>
                  Na janela de autenticação, informe usuário <span className="font-mono font-semibold">{username}</span> e sua senha (opcionalmente salve na carteira KWallet).
                </li>
                <li>
                  Você também pode ir em <strong>Rede → Pastas compartilhadas (SMB)</strong> na barra lateral.
                </li>
              </ol>
            </>
          )}

          {platform === 'linux-other' && (
            <>
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  Linux — Cinnamon (Nemo), XFCE (Thunar) e MATE (Caja)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Compatível com Linux Mint, Xubuntu, Debian XFCE/MATE e derivados.
                </p>
              </div>

              <CopySnippet
                id="other-linux-smb"
                label="Endereço SMB"
                value={smbUri}
                copiedKey={copiedKey}
                failedKey={copyFailedKey}
                onCopy={handleCopy}
              />

              <ol className="list-decimal list-inside space-y-2 text-sm text-slate-700 dark:text-slate-300">
                <li>
                  Abra o gerenciador de arquivos (<strong>Nemo</strong>, <strong>Thunar</strong> ou <strong>Caja</strong>).
                </li>
                <li>
                  Pressione <kbd className="rounded border border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-xs">Ctrl + L</kbd>, cole <span className="font-mono font-semibold">{smbUri}</span> e pressione <strong>Enter</strong>.
                </li>
                <li>
                  Informe usuário <span className="font-mono font-semibold">{username}</span>, domínio <span className="font-mono">{workgroup}</span> e sua senha.
                </li>
              </ol>

              <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-3.5 text-xs text-slate-600 dark:text-slate-400">
                <strong>Se aparecer "protocolo smb não suportado":</strong> instale o pacote <span className="font-mono font-semibold">gvfs-backends</span> na máquina cliente (<span className="font-mono">sudo apt install gvfs-backends</span>).
              </div>
            </>
          )}

          {platform === 'linux-cli' && (
            <>
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  Linux — Terminal (gio, smbclient, CIFS e fstab)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Ideal para servidores sem interface gráfica, scripts e montagem permanente ao iniciar.
                </p>
              </div>

              <div className="space-y-3">
                <CopySnippet
                  id="cli-gio"
                  label="1. Montar no desktop sem precisar de root (GVFS / Nautilus / Thunar)"
                  value={`gio mount ${smbUri}`}
                  copiedKey={copiedKey}
                  failedKey={copyFailedKey}
                  onCopy={handleCopy}
                />

                <CopySnippet
                  id="cli-smbclient"
                  label="2. Testar conexão e listar arquivos via smbclient"
                  value={`smbclient //${activeHost}/${shareNameForCmd} -U ${username}`}
                  copiedKey={copiedKey}
                  failedKey={copyFailedKey}
                  onCopy={handleCopy}
                />

                <CopySnippet
                  id="cli-cifs"
                  label="3. Montar temporariamente em uma pasta local via kernel CIFS (requer cifs-utils)"
                  value={`sudo mount -t cifs //${activeHost}/${shareNameForCmd} ${fstabMountPoint} -o username=${username},vers=3.0,uid=$(id -u),gid=$(id -g)`}
                  copiedKey={copiedKey}
                  failedKey={copyFailedKey}
                  onCopy={handleCopy}
                />
              </div>

              <div className="space-y-3 pt-4 border-t border-slate-100 dark:border-slate-800">
                <div>
                  <div className="font-semibold text-slate-900 dark:text-white text-xs uppercase tracking-wider">
                    Montagem permanente automática (/etc/fstab)
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Monta a pasta automaticamente ao ligar o computador sem expor a senha no arquivo <span className="font-mono">/etc/fstab</span>.
                  </p>
                </div>

                <CopySnippet
                  id="cli-fstab-prep"
                  label="4. Criar a pasta local e o arquivo de credenciais seguro (substitua SUA_SENHA)"
                  value={fstabPrepCmd}
                  copiedKey={copiedKey}
                  failedKey={copyFailedKey}
                  onCopy={handleCopy}
                />

                <CopySnippet
                  id="cli-fstab-line"
                  label="5. Linha para adicionar ao final do /etc/fstab (sudo nano /etc/fstab)"
                  value={fstabLine}
                  copiedKey={copiedKey}
                  failedKey={copyFailedKey}
                  onCopy={handleCopy}
                />

                <CopySnippet
                  id="cli-fstab-apply"
                  label="6. Recarregar e testar a montagem sem precisar reiniciar"
                  value={fstabApplyCmd}
                  copiedKey={copiedKey}
                  failedKey={copyFailedKey}
                  onCopy={handleCopy}
                />

                <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-3 text-xs text-slate-600 dark:text-slate-400 space-y-1">
                  <div>
                    <strong>Por que usar <span className="font-mono">_netdev,nofail,x-systemd.automount</span>:</strong> aguarda a rede ficar pronta, monta sob demanda e impede que o Linux trave na inicialização se o servidor estiver desligado.
                  </div>
                  <div>
                    Caso o seu usuário local tenha UID/GID diferente de <span className="font-mono">1000</span>, verifique com <span className="font-mono">id</span> e ajuste <span className="font-mono">uid=</span> e <span className="font-mono">gid=</span> na linha do <span className="font-mono">/etc/fstab</span>.
                  </div>
                </div>
              </div>

              <p className="text-xs text-slate-500 dark:text-slate-400">
                Se <span className="font-mono">mount -t cifs</span> não estiver disponível no cliente, instale com <span className="font-mono">sudo apt install cifs-utils</span>. Para testar a lista de pastas disponíveis no servidor, execute <span className="font-mono">smbclient -L //{activeHost} -U {username}</span>.
              </p>
            </>
          )}

          {platform === 'macos' && (
            <>
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  macOS (Finder — MacBook, iMac, Mac Mini)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Compatível com SMB3 e descoberta Bonjour/mDNS nativos do macOS.
                </p>
              </div>

              <CopySnippet
                id="mac-smb"
                label="Endereço SMB para o Finder"
                value={smbUri}
                copiedKey={copiedKey}
                failedKey={copyFailedKey}
                onCopy={handleCopy}
              />

              <ol className="list-decimal list-inside space-y-2 text-sm text-slate-700 dark:text-slate-300">
                <li>
                  Clique na área de trabalho ou abra o <strong>Finder</strong>.
                </li>
                <li>
                  Pressione <kbd className="rounded border border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-xs">⌘ + K</kbd> (ou menu superior <strong>Ir → Conectar ao Servidor</strong>).
                </li>
                <li>
                  Cole <span className="font-mono font-semibold">{smbUri}</span> e clique em <strong>Conectar</strong>.
                </li>
                <li>
                  Escolha <strong>Usuário Registrado</strong>, informe o nome <span className="font-mono font-semibold">{username}</span> e sua senha. Marque <strong>Lembrar esta senha nas minhas chaves</strong> para reconexão automática.
                </li>
                <li>
                  Dica: para montar sempre ao ligar o Mac, arraste o volume montado para <strong>Ajustes do Sistema → Geral → Itens de Início</strong>.
                </li>
              </ol>
            </>
          )}

          {platform === 'android' && (
            <>
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  Android (Celulares e Tablets)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Acesse pela mesma rede Wi-Fi usando o gerenciador de arquivos nativo (Samsung) ou um app compatível com SMBv2/v3.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <CopySnippet
                  id="android-host"
                  label="Servidor / Host"
                  value={activeHost}
                  copiedKey={copiedKey}
                  failedKey={copyFailedKey}
                  onCopy={handleCopy}
                />
                <CopySnippet
                  id="android-user"
                  label="Usuário (Porta 445)"
                  value={username}
                  copiedKey={copiedKey}
                  failedKey={copyFailedKey}
                  onCopy={handleCopy}
                />
              </div>

              <div className="space-y-2.5 text-sm text-slate-700 dark:text-slate-300">
                <ol className="list-decimal list-inside space-y-2">
                  <li>
                    Conecte o celular na mesma rede Wi-Fi do servidor SambaGuard.
                  </li>
                  <li>
                    Abra o app <strong>Meus Arquivos</strong> (Samsung) ou instale um gerenciador com suporte SMB3 como <strong>Material Files</strong> (open-source), <strong>Cx Explorador de Arquivos</strong> ou <strong>Solid Explorer</strong>.
                  </li>
                  <li>
                    Toque em <strong>Armazenamento de rede → Adicionar servidor → SMB (Samba)</strong>.
                  </li>
                  <li>
                    Preencha <strong>Endereço/Host:</strong> <span className="font-mono font-semibold">{activeHost}</span>, <strong>Porta:</strong> <span className="font-mono">445</span>, <strong>Usuário:</strong> <span className="font-mono font-semibold">{username}</span> e sua senha.
                  </li>
                </ol>
              </div>

              <div className="rounded-lg border border-amber-200 dark:border-amber-900/70 bg-amber-50/70 dark:bg-amber-950/30 p-3.5 text-xs text-amber-800 dark:text-amber-300">
                <strong>Dica no Android:</strong> alguns aparelhos Android não resolvem nomes <span className="font-mono">.local</span>. Se o app não encontrar <span className="font-mono">{info?.mdnsHost}</span>, troque o seletor <strong>Endereço do servidor</strong> no topo desta página para o <strong>IP da rede local</strong>.
              </div>
            </>
          )}

          {platform === 'ios' && (
            <>
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  iOS e iPadOS (iPhone e iPad)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Funciona diretamente no aplicativo nativo Arquivos (Files) da Apple, sem instalar nada.
                </p>
              </div>

              <CopySnippet
                id="ios-smb"
                label="Endereço do Servidor (App Arquivos)"
                value={smbRootUri}
                copiedKey={copiedKey}
                failedKey={copyFailedKey}
                onCopy={handleCopy}
              />

              <ol className="list-decimal list-inside space-y-2 text-sm text-slate-700 dark:text-slate-300">
                <li>
                  Conecte o iPhone/iPad na mesma rede Wi-Fi do servidor e abra o app nativo <strong>Arquivos (Files)</strong>.
                </li>
                <li>
                  Na aba <strong>Explorar</strong>, toque no botão <strong>···</strong> no canto superior direito e selecione <strong>Conectar ao Servidor</strong>.
                </li>
                <li>
                  Informe <span className="font-mono font-semibold">{smbRootUri}</span> e toque em <strong>Conectar</strong>.
                </li>
                <li>
                  Selecione <strong>Usuário Registrado</strong>, digite o nome <span className="font-mono font-semibold">{username}</span> e sua senha, e toque em <strong>Seguinte</strong>.
                </li>
                <li>
                  As pastas autorizadas aparecerão automaticamente na seção <strong>Compartilhados</strong>.
                </li>
              </ol>
            </>
          )}

          {platform === 'chromeos' && (
            <>
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  ChromeOS (Chromebook)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Montagem nativa de pastas SMB pelo app Arquivos do ChromeOS.
                </p>
              </div>

              <CopySnippet
                id="cros-unc"
                label="URL do compartilhamento de arquivos"
                value={uncSharePath}
                copiedKey={copiedKey}
                failedKey={copyFailedKey}
                onCopy={handleCopy}
              />

              <ol className="list-decimal list-inside space-y-2 text-sm text-slate-700 dark:text-slate-300">
                <li>
                  Abra o app <strong>Arquivos</strong> no Chromebook.
                </li>
                <li>
                  Clique no menu <strong>⋮</strong> (canto superior direito) → <strong>Serviços → Compartilhamento de arquivos SMB</strong>.
                </li>
                <li>
                  Em <strong>URL do compartilhamento</strong>, cole <span className="font-mono font-semibold">{uncSharePath}</span>.
                </li>
                <li>
                  Preencha <strong>Nome de usuário:</strong> <span className="font-mono font-semibold">{username}</span> e sua senha, e clique em <strong>Adicionar</strong>.
                </li>
              </ol>
            </>
          )}

          {platform === 'web' && (
            <>
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  Navegador Web (Chrome, Firefox, Edge, Safari — qualquer dispositivo)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Não precisa configurar SMB nem instalar aplicativos: envie, baixe e organize arquivos direto pelo painel.
                </p>
              </div>

              <CopySnippet
                id="web-url"
                label="Endereço do painel Web"
                value={webUrl}
                copiedKey={copiedKey}
                failedKey={copyFailedKey}
                onCopy={handleCopy}
              />

              <ol className="list-decimal list-inside space-y-2 text-sm text-slate-700 dark:text-slate-300">
                <li>
                  Acesse <span className="font-mono font-semibold">{webUrl}</span> em qualquer navegador atualizado.
                </li>
                <li>
                  Faça login com seu usuário <span className="font-mono font-semibold">{username}</span> e sua senha.
                </li>
                <li>
                  Clique em <strong>Arquivos Web</strong> no menu lateral para abrir suas pastas, baixar arquivos ou enviar novos documentos.
                </li>
              </ol>

              {hasPermission('files:access') && onOpenWebFiles && (
                <div className="pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      const match = info?.shares.find((s) => s.name === selectedShareName);
                      onOpenWebFiles(match?.id);
                    }}
                    className="inline-flex items-center gap-2 rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-xs font-medium text-white transition-colors"
                  >
                    <FolderDown className="h-4 w-4" />
                    Abrir Arquivos Web agora
                  </button>
                </div>
              )}
            </>
          )}
        </div>
      </section>

      {/* Common Troubleshooting */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
        <div className="flex items-start gap-3">
          <div className="h-8 w-8 rounded-lg bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 flex items-center justify-center shrink-0">
            <HelpCircle className="h-4 w-4" />
          </div>
          <div className="space-y-2 text-xs text-slate-600 dark:text-slate-400">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Dicas rápidas se a conexão recusar ou não encontrar o servidor
            </h3>
            <ul className="list-disc list-inside space-y-1.5">
              <li>
                <strong>Primeira conexão após criar a conta:</strong> se o sistema pedir troca de senha no primeiro acesso Web, conclua a troca aqui no painel primeiro — a nova senha é sincronizada automaticamente para o acesso SMB/Nautilus/Windows.
              </li>
              <li>
                <strong>Nome <span className="font-mono">.local</span> não resolveu:</strong> em algumas redes Wi-Fi ou dispositivos Android/Windows sem mDNS, selecione o <strong>IP da rede local</strong> no topo desta página e tente novamente.
              </li>
              <li>
                <strong>Mesma senha do painel:</strong> o login (<span className="font-mono">{username}</span>) e a senha do compartilhamento SMB são exatamente os mesmos que você usa para entrar nesta página.
              </li>
              <li>
                <strong>Permissão negada em uma pasta específica:</strong> confirme acima se a pasta aparece na lista <em>Pastas liberadas para você</em> e se o acesso é de leitura ou escrita.
              </li>
            </ul>
          </div>
        </div>
      </section>
    </div>
  );
}
