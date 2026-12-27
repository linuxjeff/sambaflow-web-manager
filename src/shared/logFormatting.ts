import type { LogEntry, LogLevel, LogSource } from './types';

export interface SimpleLogSummary {
  title: string;
  subtitle: string | null;
  category: string;
  severityLabel: string;
}

const LEVEL_PT: Record<LogLevel, string> = {
  info: 'Informação',
  audit: 'Registro',
  warn: 'Atenção',
  error: 'Erro',
};

const SOURCE_PT: Record<LogSource, string> = {
  smbd: 'Rede SMB',
  nmbd: 'Descoberta de rede',
  audit: 'Auditoria',
  systemd: 'Sistema',
  panel: 'Painel Web',
};

const ACTION_MAP: Record<string, { title: string; category: string }> = {
  // Auth & sessions
  'auth.initial_setup': { title: 'Configuração inicial do administrador concluída', category: 'Acesso' },
  'auth.login': { title: 'Login realizado no painel', category: 'Acesso' },
  'auth.login_2fa': { title: 'Login realizado com verificação em 2 etapas', category: 'Acesso' },
  'auth.login_2fa_recovery': { title: 'Login realizado com código de recuperação 2FA', category: 'Acesso' },
  'auth.login_password_change_required': { title: 'Login realizado (troca de senha pendente)', category: 'Acesso' },
  'auth.login_failed': { title: 'Tentativa de login recusada', category: 'Segurança' },
  'auth.2fa_challenge_issued': { title: 'Código de verificação 2FA solicitado', category: 'Segurança' },
  'auth.2fa_failed': { title: 'Código 2FA incorreto', category: 'Segurança' },
  'auth.2fa_replayed': { title: 'Tentativa de reutilização de código 2FA bloqueada', category: 'Segurança' },
  'auth.reauth_failed': { title: 'Confirmação de identidade recusada em ação crítica', category: 'Segurança' },
  'auth.logout': { title: 'Sessão encerrada pelo usuário', category: 'Acesso' },
  'auth.password_changed': { title: 'Senha alterada', category: 'Segurança' },
  'auth.2fa_enabled': { title: 'Autenticação em 2 etapas ativada', category: 'Segurança' },
  'auth.2fa_disabled': { title: 'Autenticação em 2 etapas desativada', category: 'Segurança' },
  'auth.2fa_recovery_regenerated': { title: 'Novos códigos de recuperação 2FA gerados', category: 'Segurança' },
  'auth.2fa_prompt_snoozed': { title: 'Lembrete de 2FA adiado pelo usuário', category: 'Segurança' },

  // Samba users & groups
  'samba_user.created': { title: 'Novo usuário Samba criado', category: 'Usuários' },
  'samba_user.updated': { title: 'Usuário Samba atualizado', category: 'Usuários' },
  'samba_user.deleted': { title: 'Usuário Samba removido', category: 'Usuários' },
  'samba_user.2fa_reset': { title: '2FA de usuário resetado', category: 'Usuários' },
  'samba_group.created': { title: 'Novo grupo POSIX criado', category: 'Usuários' },
  'permissions.matrix_updated': { title: 'Permissões de pasta atualizadas', category: 'Permissões' },

  // Shares & directories
  'share.created': { title: 'Novo compartilhamento criado', category: 'Pastas' },
  'share.updated': { title: 'Compartilhamento atualizado', category: 'Pastas' },
  'share.deleted': { title: 'Compartilhamento removido', category: 'Pastas' },
  'share.expired': { title: 'Compartilhamento temporário expirado', category: 'Pastas' },
  'directory.created': { title: 'Nova pasta criada no servidor', category: 'Pastas' },
  'directory.chmod': { title: 'Permissões POSIX de diretório alteradas', category: 'Pastas' },
  'smbconf.global_updated': { title: 'Configuração global do Samba atualizada', category: 'Samba' },
  'smbconf.validated': { title: 'Configuração do Samba validada com sucesso', category: 'Samba' },
  'smbconf.validation_failed': { title: 'Erro na validação do smb.conf', category: 'Samba' },
  'smbconf.synced': { title: 'Configuração do Samba aplicada', category: 'Samba' },
  'smbconf.sync_warning': { title: 'Aviso ao sincronizar smb.conf', category: 'Samba' },

  // Web files & delegations
  'web.file_preview': { title: 'Arquivo visualizado na Web', category: 'Arquivos' },
  'web.file_download': { title: 'Arquivo baixado pela Web', category: 'Arquivos' },
  'web.file_upload': { title: 'Arquivo enviado pela Web', category: 'Arquivos' },
  'web.folder_created': { title: 'Pasta criada via Arquivos Web', category: 'Arquivos' },
  'web.item_deleted': { title: 'Item removido via Arquivos Web', category: 'Arquivos' },
  'delegation.created': { title: 'Acesso temporário compartilhado com colega', category: 'Arquivos' },
  'delegation.revoked': { title: 'Acesso temporário revogado', category: 'Arquivos' },
  'delegation.expired': { title: 'Acesso temporário expirado', category: 'Arquivos' },

  // RBAC
  'rbac.user_created': { title: 'Operador do painel criado', category: 'RBAC' },
  'rbac.user_updated': { title: 'Operador do painel atualizado', category: 'RBAC' },
  'rbac.user_deleted': { title: 'Operador do painel removido', category: 'RBAC' },
  'rbac.user_2fa_reset': { title: '2FA de operador resetado', category: 'RBAC' },
  'rbac.user_session_policy_updated': { title: 'Política de sessão individual alterada', category: 'RBAC' },
  'rbac.session_policy_updated': { title: 'Política global de segurança e sessões alterada', category: 'RBAC' },
  'rbac.profile_created': { title: 'Perfil de acesso criado', category: 'RBAC' },
  'rbac.profile_updated': { title: 'Perfil de acesso atualizado', category: 'RBAC' },
  'rbac.profile_deleted': { title: 'Perfil de acesso removido', category: 'RBAC' },
  'rbac.group_created': { title: 'Grupo RBAC criado', category: 'RBAC' },
  'rbac.group_updated': { title: 'Grupo RBAC atualizado', category: 'RBAC' },
  'rbac.group_deleted': { title: 'Grupo RBAC removido', category: 'RBAC' },

  // Backup
  'backup.local_created': { title: 'Backup local salvo no servidor', category: 'Backup' },
  'backup.local_downloaded': { title: 'Backup local baixado', category: 'Backup' },
  'backup.manual_downloaded': { title: 'Backup manual baixado', category: 'Backup' },
  'backup.local_deleted': { title: 'Backup local removido', category: 'Backup' },
  'backup.remote_pushed': { title: 'Backup enviado para destino remoto', category: 'Backup' },
  'backup.remote_config_updated': { title: 'Destino remoto de backup atualizado', category: 'Backup' },
  'backup.schedule_updated': { title: 'Agendamento de backup atualizado', category: 'Backup' },
  'backup.scheduled_completed': { title: 'Backup agendado concluído', category: 'Backup' },
  'backup.scheduled_failed': { title: 'Falha no backup agendado', category: 'Backup' },
  'backup.restored': { title: 'Backup restaurado no servidor', category: 'Backup' },

  // System, TLS & logs
  'system.settings_updated': { title: 'Configurações de rede e portas atualizadas', category: 'Sistema' },
  'system.panel_restart_requested': { title: 'Reinício do painel solicitado', category: 'Sistema' },
  'tls.custom_certificate_installed': { title: 'Certificado HTTPS instalado', category: 'Segurança' },
  'tls.self_signed_generated': { title: 'Certificado HTTPS autoassinado gerado', category: 'Segurança' },
  'tls.disabled': { title: 'HTTPS desativado (voltou para HTTP)', category: 'Segurança' },
  'logs.retention_updated': { title: 'Retenção de logs atualizada', category: 'Logs' },
  'service.boot': { title: 'SambaGuard iniciado', category: 'Sistema' },
  'smbd.ready': { title: 'Serviço de arquivos SMB pronto', category: 'Samba' },
  'nmbd.ready': { title: 'Descoberta de rede NetBIOS ativa', category: 'Samba' },
  'service.start': { title: 'Serviço iniciado', category: 'Sistema' },
  'service.stop': { title: 'Serviço parado', category: 'Sistema' },
  'service.restart': { title: 'Serviço reiniciado', category: 'Sistema' },
  'service.reload': { title: 'Serviço recarregado', category: 'Sistema' },
};

export function summarizeLogEntrySimple(entry: LogEntry): SimpleLogSummary {
  const mapped = ACTION_MAP[entry.action];
  const severityLabel = LEVEL_PT[entry.level] ?? 'Evento';

  if (mapped) {
    // Keep subtitle short & clean for simplified mode
    const cleanedMsg = entry.message.trim();
    const shortSubtitle =
      cleanedMsg.length > 120 ? `${cleanedMsg.slice(0, 117).trimEnd()}...` : cleanedMsg;
    return {
      title: mapped.title,
      subtitle: shortSubtitle || null,
      category: mapped.category,
      severityLabel,
    };
  }

  // Fallback for dynamic/syslog events
  const sourceLabel = SOURCE_PT[entry.source] ?? 'Sistema';
  const cleaned = entry.message.trim();
  const title = cleaned.length > 96 ? `${cleaned.slice(0, 93).trimEnd()}...` : cleaned || entry.action;
  return {
    title,
    subtitle: null,
    category: sourceLabel,
    severityLabel,
  };
}

export function formatSimpleDateTime(iso: string): string {
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  const now = new Date();
  const sameDay =
    dt.getFullYear() === now.getFullYear() &&
    dt.getMonth() === now.getMonth() &&
    dt.getDate() === now.getDate();

  const time = dt.toLocaleTimeString('pt-BR', {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });

  if (sameDay) return time;

  const day = String(dt.getDate()).padStart(2, '0');
  const month = String(dt.getMonth() + 1).padStart(2, '0');
  return `${day}/${month} ${time}`;
}

export function formatDetailedTimestamp(iso: string): string {
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  const datePart = dt.toLocaleDateString('pt-BR');
  const timePart = dt.toLocaleTimeString('pt-BR', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
  const ms = String(dt.getMilliseconds()).padStart(3, '0');
  return `${datePart} ${timePart}.${ms}`;
}

export function formatSimpleLogExportLine(entry: LogEntry): string {
  const summary = summarizeLogEntrySimple(entry);
  const dt = new Date(entry.timestamp);
  const when = Number.isNaN(dt.getTime())
    ? entry.timestamp
    : dt.toLocaleString('pt-BR', {
        day: '2-digit',
        month: '2-digit',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        hour12: false,
      });

  const parts = [`${when} | ${summary.severityLabel} | ${summary.category}: ${summary.title}`];
  if (entry.username) parts.push(`Usuário: ${entry.username}`);
  if (entry.share) parts.push(`Pasta: [${entry.share}]`);
  if (summary.subtitle && summary.subtitle !== summary.title) {
    parts.push(`Resumo: ${summary.subtitle}`);
  }
  return parts.join(' — ');
}

export function formatDetailedLogExportLine(entry: LogEntry): string {
  const fields: string[] = [
    entry.timestamp,
    `local="${formatDetailedTimestamp(entry.timestamp)}"`,
    `id=${entry.id}`,
    `source=${entry.source}`,
    `level=${entry.level.toUpperCase()}`,
    `action=${entry.action}`,
  ];
  if (entry.host) fields.push(`host=${entry.host}`);
  if (typeof entry.pid === 'number') fields.push(`pid=${entry.pid}`);
  if (entry.username) fields.push(`user=${entry.username}`);
  if (entry.clientIp) fields.push(`ip=${entry.clientIp}`);
  if (entry.share) fields.push(`share=${entry.share}`);
  if (entry.details && Object.keys(entry.details).length > 0) {
    fields.push(`details=${JSON.stringify(entry.details)}`);
  }
  fields.push(`message="${entry.message.replace(/"/g, '\\"')}"`);
  return fields.join(' ');
}
