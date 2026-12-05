import React from 'react';
import { Download } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { apiDownloadText } from '../../services/api';

const INSTALL_COMMANDS = `# 1. Baixar o pacote .deb gerado pelo GitHub Actions (Release / Artifact)
sudo apt-get update
sudo apt-get install -y ./sambaguard-web_1.0.0_all.deb

# 2. Verificar serviços provisionados automaticamente pelo postinst
systemctl status smbd nmbd sambaguard-web

# 3. Acessar o painel web e concluir o bootstrap do Super Administrador
#    http://<IP-DO-SERVIDOR>:3000`;

const SYSTEMD_SNIPPET = `[Unit]
Description=SambaGuard Web Administration Daemon
After=network-online.target smbd.service nmbd.service
Wants=network-online.target

[Service]
Type=simple
User=sambaguard
Group=sambaguard
WorkingDirectory=/opt/sambaguard-web
EnvironmentFile=/etc/sambaguard/sambaguard.env
ExecStart=/usr/bin/node /opt/sambaguard-web/dist/server.mjs
Restart=on-failure
RestartSec=3
PrivateTmp=true
ProtectHome=true

[Install]
WantedBy=multi-user.target`;

export function PackagingView() {
  const { token, hasPermission } = useAuth();
  const canExport = hasPermission('config:export');

  return (
    <div className="space-y-6 max-w-5xl">
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Empacotamento Debian (.deb) e CI/CD GitHub Actions
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400 mt-1 max-w-2xl">
              O pacote <span className="font-mono">sambaguard-web</span> é empacotado com arquitetura independente (<span className="font-mono">Architecture: all</span>) sem módulos C++ nativos, garantindo instalação limpa tanto no Debian 13 quanto no Ubuntu 26.04 LTS.
            </p>
          </div>
          {canExport && token && (
            <button
              type="button"
              onClick={() =>
                void apiDownloadText('/api/config/smb-conf/download', token, 'smb.conf')
              }
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" />
              Exportar smb.conf atual
            </button>
          )}
        </div>

        <div className="mt-6 overflow-x-auto border-t border-slate-200 dark:border-slate-800 pt-5">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-2.5 pr-4 font-medium">Distribuição Alvo</th>
                <th className="py-2.5 px-4 font-medium">Dependências APT resolvidas</th>
                <th className="py-2.5 px-4 font-medium">Automação postinst</th>
                <th className="py-2.5 pl-4 font-medium">Validação CI</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-slate-700 dark:text-slate-300">
              <tr>
                <td className="py-3 pr-4 font-medium text-slate-900 dark:text-white whitespace-nowrap">
                  Debian 13 (Trixie)
                </td>
                <td className="py-3 px-4 font-mono">
                  samba, samba-common-bin, acl, nodejs (&gt;= 20), systemd, openssl
                </td>
                <td className="py-3 px-4">
                  Cria usuário sambaguard, sudoers mínimo, /srv/samba, SESSION_SECRET e habilita smbd/nmbd/sambaguard-web
                </td>
                <td className="py-3 pl-4 font-mono">debian:13 container</td>
              </tr>
              <tr>
                <td className="py-3 pr-4 font-medium text-slate-900 dark:text-white whitespace-nowrap">
                  Ubuntu 26.04 LTS (Resolute)
                </td>
                <td className="py-3 px-4 font-mono">
                  samba, samba-common-bin, acl, nodejs (&gt;= 20), systemd, openssl
                </td>
                <td className="py-3 px-4">
                  Idêntica ao Debian 13, com integração opcional de regras UFW quando ativo
                </td>
                <td className="py-3 pl-4 font-mono">ubuntu:26.04 / devel</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Instalação via APT no servidor Linux
            </h3>
          </div>
          <pre className="p-5 bg-slate-950 text-slate-200 font-mono text-xs leading-relaxed overflow-x-auto">
            {INSTALL_COMMANDS}
          </pre>
        </section>

        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Unidade systemd (sambaguard-web.service)
            </h3>
          </div>
          <pre className="p-5 bg-slate-950 text-slate-200 font-mono text-xs leading-relaxed overflow-x-auto">
            {SYSTEMD_SNIPPET}
          </pre>
        </section>
      </div>
    </div>
  );
}
