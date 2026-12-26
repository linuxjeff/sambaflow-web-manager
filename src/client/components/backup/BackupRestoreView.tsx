import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  Building2,
  CalendarClock,
  CheckCircle2,
  Cloud,
  CloudUpload,
  Database,
  Download,
  FolderSync,
  Globe,
  HardDrive,
  History,
  Info,
  KeyRound,
  Lock,
  LockOpen,
  Play,
  RefreshCw,
  RotateCcw,
  Save,
  Server,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-react';
import type {
  BackupInspectResult,
  BackupLocalRecord,
  BackupOverviewResponse,
  BackupRemoteType,
  BackupRestoreResult,
  BackupScheduleFrequency,
} from '../../../shared/types';
import { useAuth } from '../../context/AuthContext';
import { apiRequest, buildReauthPayload } from '../../services/api';

type BackupTab = 'manual' | 'remote' | 'schedule';

const CHUNK_SIZE_BYTES = 16 * 1024 * 1024; // 16 MB
const MAX_CHUNK_RETRIES = 4;

const WEEKDAYS = [
  { value: 0, label: 'Dom' },
  { value: 1, label: 'Seg' },
  { value: 2, label: 'Ter' },
  { value: 3, label: 'Qua' },
  { value: 4, label: 'Qui' },
  { value: 5, label: 'Sex' },
  { value: 6, label: 'Sáb' },
];

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString('pt-BR', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 1000) return `${Math.max(1, Math.round(ms))} ms`;
  const secs = ms / 1000;
  if (secs < 60) return `${secs.toFixed(1)} s`;
  const mins = Math.floor(secs / 60);
  const rem = Math.round(secs % 60);
  return `${mins}m ${rem}s`;
}

function historyKindLabel(kind: string): string {
  switch (kind) {
    case 'manual-download':
      return 'Download manual';
    case 'local-copy':
      return 'Cópia local';
    case 'remote-push':
      return 'Envio remoto';
    case 'scheduled':
      return 'Agendado';
    case 'restore':
      return 'Restauração';
    default:
      return kind;
  }
}

export function BackupRestoreView() {
  const { token, user, refreshUser } = useAuth();
  const [activeTab, setActiveTab] = useState<BackupTab>('manual');
  const [overview, setOverview] = useState<BackupOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  // --- Manual Download State ---
  const [dlIncludeFiles, setDlIncludeFiles] = useState(true);
  const [dlEncrypt, setDlEncrypt] = useState(true);
  const [dlUseDefaultPwd, setDlUseDefaultPwd] = useState(false);
  const [dlPassword, setDlPassword] = useState('');
  const [dlPasswordConfirm, setDlPasswordConfirm] = useState('');
  const [dlBusy, setDlBusy] = useState(false);

  // --- Chunked Restore State ---
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [restoreFile, setRestoreFile] = useState<File | null>(null);
  const [uploadId, setUploadId] = useState<string | null>(null);
  const [uploadProgress, setUploadProgress] = useState<{
    active: boolean;
    sentBytes: number;
    totalBytes: number;
    retrying: boolean;
  }>({ active: false, sentBytes: 0, totalBytes: 0, retrying: false });
  const [inspectResult, setInspectResult] = useState<BackupInspectResult | null>(null);
  const [restorePassword, setRestorePassword] = useState('');
  const [inspectBusy, setInspectBusy] = useState(false);
  const [preserveUsers, setPreserveUsers] = useState(true);
  const [confirmRestoreOpen, setConfirmRestoreOpen] = useState(false);
  const [restoreReauth, setRestoreReauth] = useState('');
  const [restoreBusy, setRestoreBusy] = useState(false);
  const [restoreSummary, setRestoreSummary] = useState<BackupRestoreResult | null>(null);
  const [restartBusy, setRestartBusy] = useState(false);

  // --- Remote Destination State ---
  const [remoteType, setRemoteType] = useState<BackupRemoteType>('none');
  const [remoteRetention, setRemoteRetention] = useState(7);
  const [remoteIncludeFiles, setRemoteIncludeFiles] = useState(true);
  // Google Drive
  const [gdAuthMode, setGdAuthMode] = useState<'oauth' | 'service_account'>('oauth');
  const [gdClientId, setGdClientId] = useState('');
  const [gdClientSecret, setGdClientSecret] = useState('');
  const [gdRefreshToken, setGdRefreshToken] = useState('');
  const [gdServiceAccountJson, setGdServiceAccountJson] = useState('');
  const [gdFolderId, setGdFolderId] = useState('');
  const [gdSharedDriveId, setGdSharedDriveId] = useState('');
  // Microsoft OneDrive / SharePoint
  const [odTenantId, setOdTenantId] = useState('common');
  const [odClientId, setOdClientId] = useState('');
  const [odClientSecret, setOdClientSecret] = useState('');
  const [odRefreshToken, setOdRefreshToken] = useState('');
  const [odFolderPath, setOdFolderPath] = useState('/SambaGuardBackups');
  const [odDriveId, setOdDriveId] = useState('');
  // Dropbox
  const [dbxAppKey, setDbxAppKey] = useState('');
  const [dbxAppSecret, setDbxAppSecret] = useState('');
  const [dbxRefreshToken, setDbxRefreshToken] = useState('');
  const [dbxAccessToken, setDbxAccessToken] = useState('');
  const [dbxFolderPath, setDbxFolderPath] = useState('/SambaGuardBackups');
  // MEGA
  const [megaMode, setMegaMode] = useState<'s4' | 'webdav'>('s4');
  const [megaS4Region, setMegaS4Region] = useState('eu-central-1');
  const [megaS4Endpoint, setMegaS4Endpoint] = useState('');
  const [megaS4Bucket, setMegaS4Bucket] = useState('');
  const [megaS4Prefix, setMegaS4Prefix] = useState('sambaguard-backups/');
  const [megaS4AccessKeyId, setMegaS4AccessKeyId] = useState('');
  const [megaS4SecretKey, setMegaS4SecretKey] = useState('');
  const [megaWdUrl, setMegaWdUrl] = useState('');
  const [megaWdUser, setMegaWdUser] = useState('');
  const [megaWdPassword, setMegaWdPassword] = useState('');
  // Enterprise (S3, WebDAV, Folder, HTTP)
  const [s3Endpoint, setS3Endpoint] = useState('');
  const [s3Region, setS3Region] = useState('us-east-1');
  const [s3Bucket, setS3Bucket] = useState('');
  const [s3Prefix, setS3Prefix] = useState('sambaguard-backups/');
  const [s3AccessKeyId, setS3AccessKeyId] = useState('');
  const [s3SecretKey, setS3SecretKey] = useState('');
  const [s3ForcePathStyle, setS3ForcePathStyle] = useState(true);
  const [wdUrl, setWdUrl] = useState('');
  const [wdUser, setWdUser] = useState('');
  const [wdPassword, setWdPassword] = useState('');
  const [folderPath, setFolderPath] = useState('');
  const [httpUrl, setHttpUrl] = useState('');
  const [httpMethod, setHttpMethod] = useState<'PUT' | 'POST'>('PUT');
  const [httpToken, setHttpToken] = useState('');
  const [remoteTesting, setRemoteTesting] = useState(false);
  const [remoteSaving, setRemoteSaving] = useState(false);
  const [remotePushing, setRemotePushing] = useState(false);
  const [remoteReauth, setRemoteReauth] = useState('');
  const [remoteActionFeedback, setRemoteActionFeedback] = useState<{
    kind: 'info' | 'ok' | 'err';
    text: string;
    at: string;
  } | null>(null);

  // --- Schedule & Local Copies State ---
  const [schedEnabled, setSchedEnabled] = useState(false);
  const [schedFreq, setSchedFreq] = useState<BackupScheduleFrequency>('daily');
  const [schedTime, setSchedTime] = useState('02:00');
  const [schedDays, setSchedDays] = useState<number[]>([0, 3]);
  const [schedIntervalHours, setSchedIntervalHours] = useState(24);
  const [schedLocalRetention, setSchedLocalRetention] = useState(7);
  const [schedIncludeFiles, setSchedIncludeFiles] = useState(true);
  const [schedPushRemote, setSchedPushRemote] = useState(false);
  const [schedDefaultPwd, setSchedDefaultPwd] = useState('');
  const [schedDefaultPwdConfirm, setSchedDefaultPwdConfirm] = useState('');
  const [schedClearDefaultPwd, setSchedClearDefaultPwd] = useState(false);
  const [schedSaving, setSchedSaving] = useState(false);
  const [localCreating, setLocalCreating] = useState(false);
  const [confirmDeleteLocalId, setConfirmDeleteLocalId] = useState<string | null>(null);
  const [localRestoreTarget, setLocalRestoreTarget] = useState<BackupLocalRecord | null>(null);
  const [localRestorePwd, setLocalRestorePwd] = useState('');
  const [localRestoreReauth, setLocalRestoreReauth] = useState('');
  const [localRestorePreserveUsers, setLocalRestorePreserveUsers] = useState(true);
  const [localRestoreBusy, setLocalRestoreBusy] = useState(false);

  const hydrateForms = useCallback((data: BackupOverviewResponse) => {
    setRemoteType(data.remote.type);
    setRemoteRetention(data.remote.retentionCount);
    setRemoteIncludeFiles(data.remote.includeShareFiles);
    setGdAuthMode(data.remote.gdrive?.authMode === 'service_account' ? 'service_account' : 'oauth');
    setGdClientId(data.remote.gdrive?.clientId ?? '');
    setGdFolderId(data.remote.gdrive?.folderId ?? '');
    setGdSharedDriveId(data.remote.gdrive?.sharedDriveId ?? '');
    setOdTenantId(data.remote.onedrive?.tenantId || 'common');
    setOdClientId(data.remote.onedrive?.clientId ?? '');
    setOdFolderPath(data.remote.onedrive?.folderPath || '/SambaGuardBackups');
    setOdDriveId(data.remote.onedrive?.driveId ?? '');
    setDbxAppKey(data.remote.dropbox?.appKey ?? '');
    setDbxFolderPath(data.remote.dropbox?.folderPath || '/SambaGuardBackups');
    setMegaMode(data.remote.mega?.mode === 'webdav' ? 'webdav' : 's4');
    setMegaS4Region(data.remote.mega?.s4Region || 'eu-central-1');
    setMegaS4Endpoint(data.remote.mega?.s4Endpoint ?? '');
    setMegaS4Bucket(data.remote.mega?.s4Bucket ?? '');
    setMegaS4Prefix(data.remote.mega?.s4Prefix ?? 'sambaguard-backups/');
    setMegaS4AccessKeyId(data.remote.mega?.s4AccessKeyId ?? '');
    setMegaWdUrl(data.remote.mega?.webdavUrl ?? '');
    setMegaWdUser(data.remote.mega?.webdavUsername ?? '');
    setS3Endpoint(data.remote.s3.endpoint);
    setS3Region(data.remote.s3.region || 'us-east-1');
    setS3Bucket(data.remote.s3.bucket);
    setS3Prefix(data.remote.s3.prefix);
    setS3AccessKeyId(data.remote.s3.accessKeyId);
    setS3ForcePathStyle(data.remote.s3.forcePathStyle);
    setWdUrl(data.remote.webdav.url);
    setWdUser(data.remote.webdav.username);
    setFolderPath(data.remote.folder.path);
    setHttpUrl(data.remote.http.url);
    setHttpMethod(data.remote.http.method);

    setSchedEnabled(data.schedule.enabled);
    setSchedFreq(data.schedule.frequency);
    setSchedTime(data.schedule.timeOfDay || '02:00');
    setSchedDays(data.schedule.daysOfWeek || [0, 3]);
    setSchedIntervalHours(data.schedule.intervalHours || 24);
    setSchedLocalRetention(data.schedule.localRetentionCount || 7);
    setSchedIncludeFiles(data.schedule.includeShareFiles);
    setSchedPushRemote(data.schedule.pushToRemote);
    if (data.schedule.hasDefaultPassword) {
      setDlUseDefaultPwd((prev) => prev || true);
    }
  }, []);

  const loadOverview = useCallback(async () => {
    if (!token) return;
    try {
      const data = await apiRequest<BackupOverviewResponse>('/api/backup/overview', { token });
      setOverview(data);
      hydrateForms(data);
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao carregar informações de backup.',
      });
    } finally {
      setLoading(false);
    }
  }, [token, hydrateForms]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  const triggerNativeTicketDownload = async (payload: Record<string, unknown>) => {
    if (!token) return;
    const issued = await apiRequest<{
      ticket: string;
      filename: string;
      downloadUrl: string;
      expiresInSeconds: number;
    }>('/api/backup/download-ticket', {
      method: 'POST',
      token,
      body: payload,
    });

    const anchor = document.createElement('a');
    anchor.href = issued.downloadUrl;
    anchor.download = issued.filename;
    anchor.rel = 'noopener';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  };

  // --- Manual Streaming Download ---
  const handleManualDownload = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    if (dlEncrypt && !dlUseDefaultPwd) {
      if (dlPassword.length < 4) {
        setFeedback({
          kind: 'err',
          text: 'Informe uma senha de criptografia com pelo menos 4 caracteres.',
        });
        return;
      }
      if (dlPassword !== dlPasswordConfirm) {
        setFeedback({
          kind: 'err',
          text: 'A confirmação da senha de criptografia não coincide.',
        });
        return;
      }
    }

    setDlBusy(true);
    try {
      await triggerNativeTicketDownload({
        mode: 'stream',
        encrypt: dlEncrypt,
        useDefaultPassword: dlEncrypt && dlUseDefaultPwd,
        password: dlEncrypt && !dlUseDefaultPwd ? dlPassword : '',
        includeShareFiles: dlIncludeFiles,
      });
      setFeedback({
        kind: 'ok',
        text: 'Download em streaming iniciado diretamente pelo navegador.',
      });
      setTimeout(() => void loadOverview(), 2000);
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Não foi possível iniciar o download do backup.',
      });
    } finally {
      setDlBusy(false);
    }
  };

  // --- Chunked Restore Upload with Auto-Resume ---
  const resetRestoreFlow = async () => {
    if (uploadId && token) {
      await apiRequest(`/api/backup/restore/${uploadId}`, { method: 'DELETE', token }).catch(
        () => {}
      );
    }
    setRestoreFile(null);
    setUploadId(null);
    setUploadProgress({ active: false, sentBytes: 0, totalBytes: 0, retrying: false });
    setInspectResult(null);
    setRestorePassword('');
    setConfirmRestoreOpen(false);
    setRestoreSummary(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const uploadRestoreFileChunked = async (file: File) => {
    if (!token) return;
    setFeedback(null);
    setRestoreSummary(null);
    setInspectResult(null);
    setConfirmRestoreOpen(false);
    setRestorePassword('');

    // Clean any previous pending upload
    if (uploadId) {
      await apiRequest(`/api/backup/restore/${uploadId}`, { method: 'DELETE', token }).catch(
        () => {}
      );
      setUploadId(null);
    }

    setRestoreFile(file);
    setUploadProgress({ active: true, sentBytes: 0, totalBytes: file.size, retrying: false });

    try {
      const init = await apiRequest<{
        uploadId: string;
        chunkSizeBytes: number;
        receivedBytes: number;
      }>('/api/backup/restore/init', {
        method: 'POST',
        token,
        body: { filename: file.name, totalSize: file.size },
      });

      const currentUploadId = init.uploadId;
      setUploadId(currentUploadId);
      const chunkSize = init.chunkSizeBytes || CHUNK_SIZE_BYTES;
      let offset = init.receivedBytes || 0;

      while (offset < file.size) {
        const end = Math.min(file.size, offset + chunkSize);
        const slice = file.slice(offset, end);
        let attempt = 0;
        let sent = false;

        while (!sent && attempt < MAX_CHUNK_RETRIES) {
          attempt += 1;
          try {
            const res = await fetch(`/api/backup/restore/chunk/${currentUploadId}`, {
              method: 'PUT',
              headers: {
                Authorization: `Bearer ${token}`,
                'Content-Type': 'application/octet-stream',
                'X-Chunk-Offset': String(offset),
              },
              body: slice,
            });
            if (!res.ok) {
              const errData = (await res.json().catch(() => ({}))) as { error?: string };
              throw new Error(errData.error || `Falha no bloco (HTTP ${res.status})`);
            }
            offset = end;
            sent = true;
            setUploadProgress({
              active: true,
              sentBytes: offset,
              totalBytes: file.size,
              retrying: false,
            });
          } catch (chunkErr) {
            if (attempt >= MAX_CHUNK_RETRIES) {
              throw chunkErr;
            }
            setUploadProgress((prev) => ({ ...prev, retrying: true }));
            await new Promise((r) => setTimeout(r, 800 * attempt));
            // Query server status for exact resume offset
            try {
              const st = await apiRequest<{ receivedBytes: number; totalSize: number }>(
                `/api/backup/restore/status/${currentUploadId}`,
                { token }
              );
              if (st.receivedBytes >= end) {
                offset = end;
                sent = true;
                setUploadProgress({
                  active: true,
                  sentBytes: offset,
                  totalBytes: file.size,
                  retrying: false,
                });
              }
            } catch {
              // Retry same offset
            }
          }
        }
      }

      setUploadProgress({
        active: false,
        sentBytes: file.size,
        totalBytes: file.size,
        retrying: false,
      });

      // Automatically inspect header (detect .zip.enc vs plain .zip)
      setInspectBusy(true);
      const inspected = await apiRequest<BackupInspectResult>(
        `/api/backup/restore/inspect/${currentUploadId}`,
        {
          method: 'POST',
          token,
          body: {},
        }
      );
      setInspectResult(inspected);
    } catch (err) {
      setUploadProgress((prev) => ({ ...prev, active: false, retrying: false }));
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao enviar arquivo de restauração.',
      });
    } finally {
      setInspectBusy(false);
    }
  };

  const handleDecryptInspect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token || !uploadId) return;
    setFeedback(null);
    setInspectBusy(true);
    try {
      const inspected = await apiRequest<BackupInspectResult>(
        `/api/backup/restore/inspect/${uploadId}`,
        {
          method: 'POST',
          token,
          body: { password: restorePassword },
        }
      );
      setInspectResult(inspected);
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Não foi possível validar o arquivo.',
      });
    } finally {
      setInspectBusy(false);
    }
  };

  const handleCommitUploadedRestore = async () => {
    if (!token || !uploadId) return;
    if (!restoreReauth.trim()) {
      setFeedback({
        kind: 'err',
        text: 'Confirme sua senha atual do administrador (ou código 2FA) para aplicar a restauração.',
      });
      return;
    }
    setFeedback(null);
    setRestoreBusy(true);
    try {
      const result = await apiRequest<BackupRestoreResult>(
        `/api/backup/restore/commit/${uploadId}`,
        {
          method: 'POST',
          token,
          body: {
            password: restorePassword || undefined,
            preserveCurrentUsers: preserveUsers,
            ...buildReauthPayload(restoreReauth, user?.twoFactorEnabled),
          },
        }
      );
      setRestoreSummary(result);
      setUploadId(null);
      setInspectResult(null);
      setConfirmRestoreOpen(false);
      setRestoreReauth('');
      setRestoreFile(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      setFeedback({
        kind: 'ok',
        text: 'Sistema restaurado com sucesso! Sua sessão administrativa permaneceu ativa.',
      });
      await refreshUser();
      await loadOverview();
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Falha ao aplicar restauração.',
      });
    } finally {
      setRestoreBusy(false);
    }
  };

  const handleRestartPanelAfterRestore = async () => {
    if (!token) return;
    setRestartBusy(true);
    setFeedback(null);
    try {
      const res = await apiRequest<{
        ok: boolean;
        targetProtocol: 'http' | 'https';
        targetPort: number;
        warning?: string;
      }>('/api/system/restart', {
        method: 'POST',
        token,
      });
      setFeedback({
        kind: 'ok',
        text:
          res.warning ||
          `Reinício do painel agendado (${res.targetProtocol.toUpperCase()} na porta ${res.targetPort}). Aguarde alguns segundos e recarregue a página.`,
      });
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Não foi possível reiniciar o painel.',
      });
    } finally {
      setRestartBusy(false);
    }
  };

  // --- Remote Destination Actions ---
  const buildRemotePayload = () => ({
    type: remoteType,
    retentionCount: Number(remoteRetention),
    includeShareFiles: remoteIncludeFiles,
    gdrive: {
      authMode: gdAuthMode,
      clientId: gdClientId,
      clientSecret: gdClientSecret || undefined,
      refreshToken: gdRefreshToken || undefined,
      serviceAccountJson: gdServiceAccountJson || undefined,
      folderId: gdFolderId,
      sharedDriveId: gdSharedDriveId,
    },
    onedrive: {
      tenantId: odTenantId,
      clientId: odClientId,
      clientSecret: odClientSecret || undefined,
      refreshToken: odRefreshToken || undefined,
      folderPath: odFolderPath,
      driveId: odDriveId,
    },
    dropbox: {
      appKey: dbxAppKey,
      appSecret: dbxAppSecret || undefined,
      refreshToken: dbxRefreshToken || undefined,
      accessToken: dbxAccessToken || undefined,
      folderPath: dbxFolderPath,
    },
    mega: {
      mode: megaMode,
      s4Region: megaS4Region,
      s4Endpoint: megaS4Endpoint,
      s4Bucket: megaS4Bucket,
      s4Prefix: megaS4Prefix,
      s4AccessKeyId: megaS4AccessKeyId,
      s4SecretAccessKey: megaS4SecretKey || undefined,
      webdavUrl: megaWdUrl,
      webdavUsername: megaWdUser,
      webdavPassword: megaWdPassword || undefined,
    },
    s3: {
      endpoint: s3Endpoint,
      region: s3Region,
      bucket: s3Bucket,
      prefix: s3Prefix,
      accessKeyId: s3AccessKeyId,
      secretAccessKey: s3SecretKey || undefined,
      forcePathStyle: s3ForcePathStyle,
    },
    webdav: {
      url: wdUrl,
      username: wdUser,
      password: wdPassword || undefined,
    },
    folder: {
      path: folderPath,
    },
    http: {
      url: httpUrl,
      method: httpMethod,
      bearerToken: httpToken || undefined,
    },
  });

  const nowTimeLabel = () =>
    new Date().toLocaleTimeString('pt-BR', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });

  const handleSaveRemote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token) return;
    if (!remoteReauth.trim()) {
      const errMsg =
        'Confirme sua senha atual do administrador (ou código 2FA) antes de salvar o destino remoto.';
      setFeedback({ kind: 'err', text: errMsg });
      setRemoteActionFeedback({ kind: 'err', text: errMsg, at: nowTimeLabel() });
      return;
    }
    setFeedback(null);
    setRemoteSaving(true);
    setRemoteActionFeedback({
      kind: 'info',
      text: 'Salvando configuração do destino remoto...',
      at: nowTimeLabel(),
    });
    try {
      await apiRequest('/api/backup/remote', {
        method: 'PUT',
        token,
        body: {
          ...buildRemotePayload(),
          ...buildReauthPayload(remoteReauth, user?.twoFactorEnabled),
        },
      });
      setRemoteReauth('');
      setGdClientSecret('');
      setGdRefreshToken('');
      setGdServiceAccountJson('');
      setOdClientSecret('');
      setOdRefreshToken('');
      setDbxAppSecret('');
      setDbxRefreshToken('');
      setDbxAccessToken('');
      setMegaS4SecretKey('');
      setMegaWdPassword('');
      setS3SecretKey('');
      setWdPassword('');
      setHttpToken('');
      const okMsg = 'Destino remoto salvo com segurança no servidor.';
      setFeedback({ kind: 'ok', text: okMsg });
      setRemoteActionFeedback({ kind: 'ok', text: okMsg, at: nowTimeLabel() });
      await loadOverview();
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : 'Erro ao salvar destino remoto.';
      setFeedback({ kind: 'err', text: errMsg });
      setRemoteActionFeedback({ kind: 'err', text: errMsg, at: nowTimeLabel() });
    } finally {
      setRemoteSaving(false);
    }
  };

  const handleTestRemote = async () => {
    if (!token) {
      setRemoteActionFeedback({
        kind: 'err',
        text: 'Sessão expirada. Faça login novamente para testar a conexão.',
        at: nowTimeLabel(),
      });
      return;
    }
    setFeedback(null);
    setRemoteTesting(true);
    setRemoteActionFeedback({
      kind: 'info',
      text: 'Testando conexão com o destino remoto...',
      at: nowTimeLabel(),
    });
    try {
      const res = await apiRequest<{ ok: boolean; message: string }>('/api/backup/remote/test', {
        method: 'POST',
        token,
        body: buildRemotePayload(),
      });
      const okMsg = res.message || 'Conexão testada com sucesso.';
      setFeedback({ kind: 'ok', text: okMsg });
      setRemoteActionFeedback({ kind: 'ok', text: okMsg, at: nowTimeLabel() });
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : 'Falha no teste de conexão remota.';
      setFeedback({ kind: 'err', text: errMsg });
      setRemoteActionFeedback({ kind: 'err', text: errMsg, at: nowTimeLabel() });
    } finally {
      setRemoteTesting(false);
    }
  };

  const handlePushRemoteNow = async () => {
    if (!token) return;
    setFeedback(null);
    setRemotePushing(true);
    setRemoteActionFeedback({
      kind: 'info',
      text: 'Gerando e enviando backup para o destino remoto...',
      at: nowTimeLabel(),
    });
    try {
      const res = await apiRequest<{
        ok: boolean;
        destination: string;
        filename: string;
        sizeBytes: number;
        prunedCount: number;
      }>('/api/backup/remote/push', {
        method: 'POST',
        token,
        body: { useDefaultPassword: true },
      });
      const okMsg = `Backup "${res.filename}" (${formatBytes(res.sizeBytes)}) enviado para ${res.destination}.${res.prunedCount > 0 ? ` ${res.prunedCount} cópia(s) antiga(s) removida(s).` : ''}`;
      setFeedback({ kind: 'ok', text: okMsg });
      setRemoteActionFeedback({ kind: 'ok', text: okMsg, at: nowTimeLabel() });
      await loadOverview();
    } catch (err) {
      const errMsg =
        err instanceof Error ? err.message : 'Erro ao enviar backup para o destino remoto.';
      setFeedback({ kind: 'err', text: errMsg });
      setRemoteActionFeedback({ kind: 'err', text: errMsg, at: nowTimeLabel() });
    } finally {
      setRemotePushing(false);
    }
  };

  // --- Schedule & Local Backups Actions ---
  const toggleWeekday = (day: number) => {
    setSchedDays((prev) =>
      prev.includes(day) ? prev.filter((d) => d !== day) : [...prev, day].sort((a, b) => a - b)
    );
  };

  const handleSaveSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token) return;
    setFeedback(null);

    if (schedDefaultPwd && schedDefaultPwd !== schedDefaultPwdConfirm) {
      setFeedback({
        kind: 'err',
        text: 'A confirmação da senha padrão de criptografia não coincide.',
      });
      return;
    }

    setSchedSaving(true);
    try {
      await apiRequest('/api/backup/schedule', {
        method: 'PUT',
        token,
        body: {
          enabled: schedEnabled,
          frequency: schedFreq,
          timeOfDay: schedTime,
          daysOfWeek: schedDays,
          intervalHours: Number(schedIntervalHours),
          localRetentionCount: Number(schedLocalRetention),
          includeShareFiles: schedIncludeFiles,
          pushToRemote: schedPushRemote,
          defaultPassword: schedDefaultPwd || undefined,
          clearDefaultPassword: schedClearDefaultPwd,
        },
      });
      setSchedDefaultPwd('');
      setSchedDefaultPwdConfirm('');
      setSchedClearDefaultPwd(false);
      setFeedback({
        kind: 'ok',
        text: 'Configurações de agendamento e criptografia padrão salvas.',
      });
      await loadOverview();
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao salvar agendamento.',
      });
    } finally {
      setSchedSaving(false);
    }
  };

  const handleCreateLocalNow = async () => {
    if (!token) return;
    setFeedback(null);
    setLocalCreating(true);
    try {
      const res = await apiRequest<{ record: BackupLocalRecord }>('/api/backup/local/run', {
        method: 'POST',
        token,
        body: { useDefaultPassword: true },
      });
      setFeedback({
        kind: 'ok',
        text: `Cópia local "${res.record.filename}" (${formatBytes(res.record.sizeBytes)}) criada no servidor.`,
      });
      await loadOverview();
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao criar cópia local.',
      });
    } finally {
      setLocalCreating(false);
    }
  };

  const handleDeleteLocal = async (id: string) => {
    if (!token) return;
    setFeedback(null);
    try {
      await apiRequest(`/api/backup/local/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        token,
      });
      setConfirmDeleteLocalId(null);
      setFeedback({ kind: 'ok', text: `Cópia local "${id}" excluída.` });
      await loadOverview();
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao excluir cópia local.',
      });
    }
  };

  const handleLocalRestoreCommit = async () => {
    if (!token || !localRestoreTarget) return;
    if (!localRestoreReauth.trim()) {
      setFeedback({
        kind: 'err',
        text: 'Confirme sua senha atual do administrador (ou código 2FA) para restaurar a cópia local.',
      });
      return;
    }
    setFeedback(null);
    setLocalRestoreBusy(true);
    try {
      const result = await apiRequest<BackupRestoreResult>(
        `/api/backup/local/${encodeURIComponent(localRestoreTarget.id)}/restore`,
        {
          method: 'POST',
          token,
          body: {
            password: localRestorePwd || undefined,
            preserveCurrentUsers: localRestorePreserveUsers,
            ...buildReauthPayload(localRestoreReauth, user?.twoFactorEnabled),
          },
        }
      );
      setRestoreSummary(result);
      setLocalRestoreTarget(null);
      setLocalRestorePwd('');
      setLocalRestoreReauth('');
      setFeedback({
        kind: 'ok',
        text: `Restauração a partir de "${localRestoreTarget.filename}" concluída com sucesso.`,
      });
      await refreshUser();
      await loadOverview();
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof Error ? err.message : 'Erro ao restaurar cópia local.',
      });
    } finally {
      setLocalRestoreBusy(false);
    }
  };

  if (loading && !overview) {
    return (
      <div className="py-16 flex items-center justify-center text-sm text-slate-500">
        Carregando módulo de Backup e Restauração...
      </div>
    );
  }

  const inv = overview?.inventory;
  const totalRecords = inv
    ? inv.records.panelUsers +
      inv.records.profiles +
      inv.records.groups +
      inv.records.shares +
      inv.records.sambaUsers +
      inv.records.sambaGroups +
      inv.records.delegatedShares
    : 0;
  const uploadPct =
    uploadProgress.totalBytes > 0
      ? Math.min(100, Math.round((uploadProgress.sentBytes / uploadProgress.totalBytes) * 100))
      : 0;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-lg font-bold text-slate-900 dark:text-white">
            Backup e Restauração
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Backup em streaming sem limite de tamanho (ZIP64 + AES-256-GCM), envio para nuvem/outro
            servidor e agendamento automático 24/7.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadOverview()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 self-start sm:self-auto"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Atualizar inventário
        </button>
      </div>

      {/* Inventory summary bar */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Banco e Configurações</span>
            <Database className="h-4 w-4 text-sky-600 dark:text-sky-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900 dark:text-white tabular-nums">
            {formatBytes(inv?.dbSizeBytes ?? 0)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            {totalRecords} registros · {inv?.records.shares ?? 0} compartilhamentos
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Arquivos e Certificados</span>
            <Archive className="h-4 w-4 text-indigo-600 dark:text-indigo-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900 dark:text-white tabular-nums">
            {inv?.attachmentsCount ?? 0}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
            {formatBytes(inv?.attachmentsSizeBytes ?? 0)} em disco
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Tamanho Total Estimado</span>
            <HardDrive className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900 dark:text-white tabular-nums">
            {formatBytes(inv?.totalSizeBytes ?? 0)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            {overview?.localBackups.length ?? 0} cópia(s) local(is) salva(s)
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Último Backup</span>
            <ShieldCheck className="h-4 w-4 text-sky-600 dark:text-sky-400" />
          </div>
          <div className="mt-2 text-sm font-semibold text-slate-900 dark:text-white tabular-nums">
            {formatDateTime(inv?.lastBackupAt)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            {overview?.schedule.enabled
              ? `Próximo: ${formatDateTime(overview.schedule.nextRunAt)}`
              : 'Agendamento automático inativo'}
          </div>
        </div>
      </div>

      {/* External share mount notice */}
      {inv && inv.externalSharePaths && inv.externalSharePaths.length > 0 && (
        <div className="flex items-start gap-2.5 rounded-xl border border-amber-200 dark:border-amber-900/70 bg-amber-50/70 dark:bg-amber-950/30 px-4 py-3 text-xs text-amber-900 dark:text-amber-200">
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
          <div className="leading-relaxed">
            <strong>Compartilhamento(s) em caminho externo:</strong>{' '}
            <span className="font-mono">{inv.externalSharePaths.join(', ')}</span>. A configuração
            desses compartilhamentos é salva no backup, mas os arquivos residem fora de{' '}
            <span className="font-mono">{inv.shareRootPath}</span> (ex.: disco ou volume externo
            montado). Ao restaurar em outro servidor, basta montar o volume no mesmo caminho.
          </div>
        </div>
      )}

      {/* Feedback Banner */}
      {feedback && (
        <div
          className={`flex items-start gap-2.5 rounded-xl border px-4 py-3 text-xs ${
            feedback.kind === 'ok'
              ? 'border-emerald-200 dark:border-emerald-900/70 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300'
              : 'border-red-200 dark:border-red-900/70 bg-red-50 dark:bg-red-950/40 text-red-700 dark:text-red-300'
          }`}
        >
          {feedback.kind === 'ok' ? (
            <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
          ) : (
            <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
          )}
          <span className="leading-relaxed">{feedback.text}</span>
        </div>
      )}

      {/* Bare-Metal Restore Summary Banner (visible from both Manual & Local Copy restores) */}
      {restoreSummary && (
        <div className="rounded-xl border border-emerald-200 dark:border-emerald-900 bg-emerald-50/70 dark:bg-emerald-950/30 p-4 space-y-2.5 text-xs text-emerald-900 dark:text-emerald-200">
          <div className="flex items-center justify-between gap-2">
            <div className="font-semibold flex items-center gap-1.5">
              <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
              Restauração completa aplicada
            </div>
            <button
              type="button"
              onClick={() => setRestoreSummary(null)}
              className="text-[11px] font-medium text-emerald-700 dark:text-emerald-300 hover:underline"
            >
              Fechar resumo
            </button>
          </div>
          <p className="leading-relaxed">
            Restaurados {restoreSummary.restoredCounts.shares} compartilhamentos,{' '}
            {restoreSummary.restoredCounts.panelUsers} usuários do painel,{' '}
            {restoreSummary.restoredCounts.sambaUsers} contas Samba,{' '}
            {restoreSummary.restoredCounts.shareFiles} arquivos e{' '}
            {restoreSummary.restoredCounts.tlsFiles} arquivo(s) TLS.
          </p>
          {restoreSummary.osSync && (
            <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-emerald-800 dark:text-emerald-300">
              <span>
                Contas/grupos sincronizados: {restoreSummary.osSync.usersSynced} usuário(s),{' '}
                {restoreSummary.osSync.groupsSynced} grupo(s)
              </span>
              {restoreSummary.osSync.sambaPassdbRestored && <span>· Senhas SMB restauradas</span>}
              {restoreSummary.osSync.portableSecretsMigrated && (
                <span>· Credenciais de nuvem/agendamento migradas</span>
              )}
              {restoreSummary.osSync.smbdReloaded && <span>· Samba recarregado</span>}
            </div>
          )}
          {restoreSummary.warnings && restoreSummary.warnings.length > 0 && (
            <ul className="space-y-1 pt-1.5 border-t border-emerald-200/80 dark:border-emerald-900/70 text-[11px] text-amber-800 dark:text-amber-300">
              {restoreSummary.warnings.map((w, idx) => (
                <li key={idx} className="flex items-start gap-1.5">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                  <span>{w}</span>
                </li>
              ))}
            </ul>
          )}
          {restoreSummary.osSync?.restartRecommended && (
            <div className="pt-2 border-t border-emerald-200/80 dark:border-emerald-900/70 flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] font-medium text-amber-900 dark:text-amber-200">
                Reinício recomendado para ativar{' '}
                {restoreSummary.osSync.targetProtocol.toUpperCase()} na porta{' '}
                {restoreSummary.osSync.targetPort}.
              </span>
              <button
                type="button"
                disabled={restartBusy}
                onClick={() => void handleRestartPanelAfterRestore()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-60 px-3 py-1.5 text-xs font-medium text-white"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${restartBusy ? 'animate-spin' : ''}`} />
                {restartBusy ? 'Reiniciando...' : 'Reiniciar painel agora'}
              </button>
            </div>
          )}
        </div>
      )}

      {/* 3 Clean Tabs */}
      <div className="border-b border-slate-200 dark:border-slate-800 flex flex-wrap gap-2">
        {[
          { id: 'manual' as const, label: 'Manual (Salvar e Restaurar)', icon: HardDrive },
          { id: 'remote' as const, label: 'Nuvem e Outro Servidor', icon: Cloud },
          { id: 'schedule' as const, label: 'Programado e Cópias no Servidor', icon: CalendarClock },
        ].map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                setActiveTab(tab.id);
                setFeedback(null);
                setRemoteActionFeedback(null);
              }}
              className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors whitespace-nowrap ${
                active
                  ? 'border-sky-600 text-sky-700 dark:text-sky-400'
                  : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <Icon className="h-4 w-4" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* TAB 1: MANUAL (SALVAR E RESTAURAR) */}
      {activeTab === 'manual' && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          {/* Card 1: Streaming Backup Download */}
          <form
            onSubmit={handleManualDownload}
            className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-5"
          >
            <div className="flex items-start gap-3">
              <div className="h-10 w-10 rounded-lg bg-sky-100 dark:bg-sky-900/40 text-sky-700 dark:text-sky-400 flex items-center justify-center shrink-0">
                <Download className="h-5 w-5" />
              </div>
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  Gerar e Baixar Backup em Streaming
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Transmite banco, configurações e arquivos em fluxo contínuo (blocos de 64 KB) via
                  ticket único de 60s, sem sobrecarregar a RAM.
                </p>
              </div>
            </div>

            <div className="space-y-3 pt-1">
              <label className="flex items-start gap-3 rounded-lg border border-slate-200 dark:border-slate-800 p-3 cursor-pointer">
                <input
                  type="checkbox"
                  checked={dlIncludeFiles}
                  onChange={(e) => setDlIncludeFiles(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-600"
                />
                <div className="text-xs">
                  <div className="font-medium text-slate-900 dark:text-white">
                    Incluir arquivos dos compartilhamentos
                  </div>
                  <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                    Inclui os {inv?.attachmentsCount ?? 0} arquivo(s) (
                    {formatBytes(inv?.attachmentsSizeBytes ?? 0)}) além do banco e configurações.
                  </div>
                </div>
              </label>

              <label className="flex items-start gap-3 rounded-lg border border-slate-200 dark:border-slate-800 p-3 cursor-pointer">
                <input
                  type="checkbox"
                  checked={dlEncrypt}
                  onChange={(e) => setDlEncrypt(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-600"
                />
                <div className="text-xs">
                  <div className="font-medium text-slate-900 dark:text-white flex items-center gap-1.5">
                    {dlEncrypt ? (
                      <Lock className="h-3.5 w-3.5 text-emerald-600" />
                    ) : (
                      <LockOpen className="h-3.5 w-3.5 text-amber-600" />
                    )}
                    Proteger backup com senha (AES-256-GCM + scrypt)
                  </div>
                  <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                    {dlEncrypt
                      ? 'Recomendado para recuperação completa em servidor novo: protege arquivo .zip.enc bloco a bloco e inclui senhas SMB, chave HTTPS e credenciais portáveis de nuvem.'
                      : 'Sem senha (.zip): chaves de nuvem, senhas SMB e chaves privadas TLS são removidas automaticamente por segurança.'}
                  </div>
                </div>
              </label>

              {dlEncrypt && (
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 p-4 space-y-3">
                  {overview?.schedule.hasDefaultPassword && (
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => setDlUseDefaultPwd(true)}
                        className={`rounded-lg px-3 py-1.5 text-xs font-medium border transition-colors ${
                          dlUseDefaultPwd
                            ? 'bg-sky-700 text-white border-sky-700'
                            : 'bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-700'
                        }`}
                      >
                        Usar senha padrão do servidor
                      </button>
                      <button
                        type="button"
                        onClick={() => setDlUseDefaultPwd(false)}
                        className={`rounded-lg px-3 py-1.5 text-xs font-medium border transition-colors ${
                          !dlUseDefaultPwd
                            ? 'bg-sky-700 text-white border-sky-700'
                            : 'bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-700'
                        }`}
                      >
                        Digitar senha personalizada
                      </button>
                    </div>
                  )}

                  {(!dlUseDefaultPwd || !overview?.schedule.hasDefaultPassword) && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                          Senha de criptografia
                        </label>
                        <input
                          type="password"
                          minLength={4}
                          required
                          autoComplete="new-password"
                          value={dlPassword}
                          onChange={(e) => setDlPassword(e.target.value)}
                          placeholder="Mínimo 4 caracteres"
                          className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                        />
                      </div>
                      <div>
                        <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                          Confirmar senha
                        </label>
                        <input
                          type="password"
                          minLength={4}
                          required
                          autoComplete="new-password"
                          value={dlPasswordConfirm}
                          onChange={(e) => setDlPasswordConfirm(e.target.value)}
                          placeholder="Repita a senha"
                          className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                        />
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="pt-2 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                Formato: {dlEncrypt ? '.zip.enc (ZIP64 criptografado)' : '.zip (ZIP64 compatível)'}
              </span>
              <button
                type="submit"
                disabled={dlBusy}
                className="inline-flex items-center gap-2 rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-60 px-4 py-2 text-sm font-medium text-white transition-colors"
              >
                <Download className="h-4 w-4" />
                {dlBusy ? 'Preparando fluxo...' : 'Baixar backup agora'}
              </button>
            </div>
          </form>

          {/* Card 2: Unlimited Chunked Restore */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-5">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="h-10 w-10 rounded-lg bg-amber-100 dark:bg-amber-900/40 text-amber-700 dark:text-amber-400 flex items-center justify-center shrink-0">
                  <Upload className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                    Restaurar a partir de Arquivo
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                    Envio em blocos de 16 MB com retomada automática, validação SHA-256 em pasta
                    isolada e troca atômica com reversão em caso de erro.
                  </p>
                </div>
              </div>
              {(restoreFile || uploadId || inspectResult) && (
                <button
                  type="button"
                  onClick={() => void resetRestoreFlow()}
                  className="text-xs font-medium text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
                >
                  Limpar
                </button>
              )}
            </div>

            {/* File Selector */}
            {!uploadProgress.active && !inspectResult && (
              <div
                onClick={() => fileInputRef.current?.click()}
                className="rounded-xl border-2 border-dashed border-slate-300 dark:border-slate-700 hover:border-sky-500 dark:hover:border-sky-500 bg-slate-50/70 dark:bg-slate-950/40 p-6 text-center cursor-pointer transition-colors"
              >
                <Upload className="h-7 w-7 mx-auto text-slate-400" />
                <div className="mt-2 text-sm font-medium text-slate-800 dark:text-slate-200">
                  Clique para selecionar um arquivo <span className="font-mono">.zip</span> ou{' '}
                  <span className="font-mono">.zip.enc</span>
                </div>
                <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  Sem limite de tamanho · compatível com backups antigos e criptografados
                </div>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".zip,.enc,application/zip,application/octet-stream"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) void uploadRestoreFileChunked(f);
                  }}
                />
              </div>
            )}

            {/* Chunked Upload Progress */}
            {uploadProgress.active && (
              <div className="rounded-lg border border-sky-200 dark:border-sky-900 bg-sky-50/60 dark:bg-sky-950/30 p-4 space-y-2.5">
                <div className="flex items-center justify-between text-xs font-medium text-slate-800 dark:text-slate-200">
                  <span className="truncate pr-2">
                    Enviando {restoreFile?.name}{' '}
                    {uploadProgress.retrying ? '(retomando conexão...)' : ''}
                  </span>
                  <span className="tabular-nums shrink-0">{uploadPct}%</span>
                </div>
                <div className="h-2 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                  <div
                    className="h-full bg-sky-600 transition-all duration-200"
                    style={{ width: `${uploadPct}%` }}
                  />
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                  {formatBytes(uploadProgress.sentBytes)} de {formatBytes(uploadProgress.totalBytes)}{' '}
                  enviados em partes de 16 MB
                </div>
              </div>
            )}

            {/* Encrypted File Password Prompt (keeps uploaded file on server for instant retry!) */}
            {inspectResult && inspectResult.requiresPassword && (
              <form
                onSubmit={handleDecryptInspect}
                className="rounded-lg border border-amber-200 dark:border-amber-900/70 bg-amber-50/70 dark:bg-amber-950/30 p-4 space-y-3"
              >
                <div className="flex items-start gap-2.5">
                  <Lock className="h-4 w-4 text-amber-700 dark:text-amber-400 shrink-0 mt-0.5" />
                  <div className="text-xs">
                    <div className="font-semibold text-slate-900 dark:text-white">
                      Backup criptografado detectado ({inspectResult.filename})
                    </div>
                    <p className="text-slate-600 dark:text-slate-300 mt-0.5">
                      Informe a senha para validar o conteúdo. Caso erre a senha, o arquivo
                      permanece pronto no servidor para nova tentativa imediata.
                    </p>
                  </div>
                </div>

                {inspectResult.passwordError && (
                  <div className="rounded-lg border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/50 px-3 py-2 text-xs text-red-700 dark:text-red-300">
                    {inspectResult.passwordError}
                  </div>
                )}

                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="password"
                    required
                    value={restorePassword}
                    onChange={(e) => setRestorePassword(e.target.value)}
                    placeholder="Digite a senha do backup..."
                    className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                  />
                  <button
                    type="submit"
                    disabled={inspectBusy}
                    className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-60 px-4 py-2 text-xs font-medium text-white whitespace-nowrap"
                  >
                    <KeyRound className="h-3.5 w-3.5" />
                    {inspectBusy ? 'Descriptografando...' : 'Desbloquear backup'}
                  </button>
                </div>
              </form>
            )}

            {/* Verified Manifest Preview & Restore Options */}
            {inspectResult && !inspectResult.requiresPassword && inspectResult.manifest && (
              <div className="rounded-lg border border-emerald-200 dark:border-emerald-900/70 bg-emerald-50/50 dark:bg-emerald-950/20 p-4 space-y-4">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-start gap-2.5">
                    <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                    <div className="text-xs">
                      <div className="font-semibold text-slate-900 dark:text-white">
                        Integridade verificada: {inspectResult.filename}
                      </div>
                      <div className="text-slate-600 dark:text-slate-400 mt-0.5">
                        Gerado em {formatDateTime(inspectResult.manifest.createdAt)} ·{' '}
                        {formatBytes(inspectResult.sizeBytes)}
                        {inspectResult.manifest.legacy ? ' · Formato legado (.zip)' : ''}
                        {inspectResult.manifest.hasSambaPassdb
                          ? ' · Inclui banco de senhas SMB'
                          : ''}
                      </div>
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                  <div className="rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-2.5">
                    <div className="text-slate-500 text-[11px]">Compartilhamentos</div>
                    <div className="font-bold text-slate-900 dark:text-white mt-0.5 tabular-nums">
                      {inspectResult.manifest.counts.shares}
                    </div>
                  </div>
                  <div className="rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-2.5">
                    <div className="text-slate-500 text-[11px]">Usuários Painel</div>
                    <div className="font-bold text-slate-900 dark:text-white mt-0.5 tabular-nums">
                      {inspectResult.manifest.counts.panelUsers}
                    </div>
                  </div>
                  <div className="rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-2.5">
                    <div className="text-slate-500 text-[11px]">Usuários Samba</div>
                    <div className="font-bold text-slate-900 dark:text-white mt-0.5 tabular-nums">
                      {inspectResult.manifest.counts.sambaUsers}
                    </div>
                  </div>
                  <div className="rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-2.5">
                    <div className="text-slate-500 text-[11px]">Arquivos</div>
                    <div className="font-bold text-slate-900 dark:text-white mt-0.5 tabular-nums">
                      {inspectResult.manifest.counts.shareFiles}
                    </div>
                  </div>
                </div>

                <label className="flex items-start gap-2.5 text-xs cursor-pointer">
                  <input
                    type="checkbox"
                    checked={preserveUsers}
                    onChange={(e) => setPreserveUsers(e.target.checked)}
                    className="mt-0.5 h-4 w-4 rounded border-slate-300 text-sky-600"
                  />
                  <span className="text-slate-700 dark:text-slate-300">
                    <strong>Manter usuários atuais do painel</strong> (recomendado). Se desmarcar, os
                    usuários do backup serão restaurados garantindo ao menos 1 administrador ativo e
                    mantendo sua sessão atual funcionando.
                  </span>
                </label>

                {!confirmRestoreOpen ? (
                  <div className="flex justify-end">
                    <button
                      type="button"
                      onClick={() => {
                        setConfirmRestoreOpen(true);
                        setRestoreReauth('');
                      }}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 px-4 py-2 text-xs font-medium text-white"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      Restaurar sistema agora
                    </button>
                  </div>
                ) : (
                  <div className="rounded-lg border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 p-3.5 space-y-3">
                    <div className="text-xs text-amber-900 dark:text-amber-200 font-medium">
                      Confirmar substituição atômica das configurações e arquivos atuais?
                    </div>
                    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2.5">
                      <div className="relative flex-1 max-w-sm">
                        <KeyRound className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                        <input
                          type="password"
                          autoComplete="current-password"
                          value={restoreReauth}
                          onChange={(e) => setRestoreReauth(e.target.value)}
                          placeholder={
                            user?.twoFactorEnabled
                              ? 'Sua senha atual ou código 2FA (6 dígitos)'
                              : 'Digite sua senha atual de administrador'
                          }
                          aria-label="Confirme sua senha atual ou código 2FA para restaurar"
                          className="w-full rounded-lg border border-amber-300 dark:border-amber-800 bg-white dark:bg-slate-900 pl-8 pr-3 py-1.5 text-xs text-slate-900 dark:text-slate-100"
                        />
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          disabled={restoreBusy}
                          onClick={() => {
                            setConfirmRestoreOpen(false);
                            setRestoreReauth('');
                          }}
                          className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300"
                        >
                          Cancelar
                        </button>
                        <button
                          type="button"
                          disabled={restoreBusy || !restoreReauth.trim()}
                          onClick={() => void handleCommitUploadedRestore()}
                          className="rounded-lg bg-red-600 hover:bg-red-700 disabled:opacity-60 px-3.5 py-1.5 text-xs font-medium text-white"
                        >
                          {restoreBusy ? 'Restaurando...' : 'Sim, restaurar agora'}
                        </button>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )}

          </div>
        </div>
      )}

      {/* TAB 2: NUVEM E OUTRO SERVIDOR */}
      {activeTab === 'remote' && (
        <form
          onSubmit={handleSaveRemote}
          className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-6"
        >
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-white">
              Destino Remoto (Nuvem ou Outro Servidor)
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Credenciais são armazenadas criptografadas no servidor e nunca retornam em texto puro.
              URLs externas passam por validação de protocolo e bloqueio contra acessos locais ou de
              metadados.
            </p>
          </div>

          {/* Destination Type Selector: Grouped Personal/Teams Clouds + Enterprise/Self-Hosted */}
          <div className="space-y-4">
            {/* Group 1: Popular Clouds */}
            <div className="space-y-2">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                <Cloud className="h-3.5 w-3.5 text-sky-600 dark:text-sky-400" />
                Nuvens Populares (Pessoal e Equipes)
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                {[
                  {
                    id: 'gdrive' as const,
                    title: 'Google Drive',
                    desc: 'Conta Google, Workspace ou Shared Drive',
                    icon: CloudUpload,
                  },
                  {
                    id: 'onedrive' as const,
                    title: 'OneDrive / SharePoint',
                    desc: 'Microsoft Pessoal, 365 ou SharePoint',
                    icon: Cloud,
                  },
                  {
                    id: 'dropbox' as const,
                    title: 'Dropbox',
                    desc: 'Dropbox Pessoal ou Business',
                    icon: Archive,
                  },
                  {
                    id: 'mega' as const,
                    title: 'MEGA',
                    desc: 'MEGA S4 (nativo) ou WebDAV / MEGAcmd',
                    icon: ShieldCheck,
                  },
                ].map((opt) => {
                  const Icon = opt.icon;
                  const selected = remoteType === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => {
                        setRemoteType(opt.id);
                        setRemoteActionFeedback(null);
                      }}
                      className={`text-left rounded-xl border p-3.5 transition-colors ${
                        selected
                          ? 'border-sky-600 bg-sky-50/70 dark:bg-sky-950/40'
                          : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                      }`}
                    >
                      <Icon
                        className={`h-4 w-4 ${
                          selected ? 'text-sky-700 dark:text-sky-400' : 'text-slate-400'
                        }`}
                      />
                      <div className="mt-2 text-xs font-semibold text-slate-900 dark:text-white">
                        {opt.title}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        {opt.desc}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Group 2: Enterprise & Self-Hosted */}
            <div className="space-y-2">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                <Building2 className="h-3.5 w-3.5 text-indigo-600 dark:text-indigo-400" />
                Corporativo e Servidores Próprios
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
                {[
                  {
                    id: 's3' as const,
                    title: 'Nuvem S3 Corporativa',
                    desc: 'AWS, R2, B2, MinIO, Wasabi, GCS',
                    icon: Database,
                  },
                  {
                    id: 'webdav' as const,
                    title: 'WebDAV / NAS',
                    desc: 'Nextcloud, Synology, Storage Box',
                    icon: FolderSync,
                  },
                  {
                    id: 'folder' as const,
                    title: 'Pasta Rede / Disco',
                    desc: '/mnt/backups ou \\\\SRV',
                    icon: HardDrive,
                  },
                  {
                    id: 'http' as const,
                    title: 'HTTP / HTTPS',
                    desc: 'PUT/POST com Bearer',
                    icon: Globe,
                  },
                  {
                    id: 'none' as const,
                    title: 'Desativado',
                    desc: 'Apenas cópias locais',
                    icon: Server,
                  },
                ].map((opt) => {
                  const Icon = opt.icon;
                  const selected = remoteType === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => {
                        setRemoteType(opt.id);
                        setRemoteActionFeedback(null);
                      }}
                      className={`text-left rounded-xl border p-3.5 transition-colors ${
                        selected
                          ? 'border-sky-600 bg-sky-50/70 dark:bg-sky-950/40'
                          : 'border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/50'
                      }`}
                    >
                      <Icon
                        className={`h-4 w-4 ${
                          selected ? 'text-sky-700 dark:text-sky-400' : 'text-slate-400'
                        }`}
                      />
                      <div className="mt-2 text-xs font-semibold text-slate-900 dark:text-white">
                        {opt.title}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                        {opt.desc}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Google Drive Config */}
          {remoteType === 'gdrive' && (
            <div className="space-y-4 pt-3 border-t border-slate-200 dark:border-slate-800">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => setGdAuthMode('oauth')}
                    className={`rounded-lg px-3 py-1.5 text-xs font-medium border transition-colors ${
                      gdAuthMode === 'oauth'
                        ? 'bg-sky-700 text-white border-sky-700'
                        : 'bg-white dark:bg-slate-950 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-700'
                    }`}
                  >
                    OAuth 2.0 (Conta Pessoal ou Workspace)
                  </button>
                  <button
                    type="button"
                    onClick={() => setGdAuthMode('service_account')}
                    className={`rounded-lg px-3 py-1.5 text-xs font-medium border transition-colors ${
                      gdAuthMode === 'service_account'
                        ? 'bg-sky-700 text-white border-sky-700'
                        : 'bg-white dark:bg-slate-950 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-700'
                    }`}
                  >
                    Service Account (Google Workspace / Corporativo)
                  </button>
                </div>
              </div>

              <div className="flex items-start gap-2 rounded-lg border border-sky-200/80 dark:border-sky-900/70 bg-sky-50/60 dark:bg-sky-950/30 px-3.5 py-2.5 text-[11px] text-sky-900 dark:text-sky-200 leading-relaxed">
                <Info className="h-3.5 w-3.5 shrink-0 mt-0.5 text-sky-600 dark:text-sky-400" />
                <div>
                  {gdAuthMode === 'oauth' ? (
                    <>
                      Crie credenciais OAuth no Google Cloud Console com a <strong>Google Drive API</strong>{' '}
                      ativada e gere um <strong>Refresh Token</strong> (escopo{' '}
                      <span className="font-mono">drive.file</span> ou <span className="font-mono">drive</span>)
                      para renovação automática 24/7 sem expirar.
                    </>
                  ) : (
                    <>
                      Ideal para empresas com Google Workspace: cole o JSON da{' '}
                      <strong>Service Account</strong> e compartilhe a pasta (ou Drive Compartilhado) com o{' '}
                      <span className="font-mono">client_email</span> da conta de serviço com permissão de Editor.
                    </>
                  )}
                </div>
              </div>

              {gdAuthMode === 'oauth' ? (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="md:col-span-2">
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      OAuth Client ID
                    </label>
                    <input
                      type="text"
                      required
                      value={gdClientId}
                      onChange={(e) => setGdClientId(e.target.value)}
                      placeholder="1234567890-abcdef.apps.googleusercontent.com"
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      OAuth Client Secret
                    </label>
                    <input
                      type="password"
                      autoComplete="new-password"
                      value={gdClientSecret}
                      onChange={(e) => setGdClientSecret(e.target.value)}
                      placeholder={
                        overview?.remote.gdrive?.hasClientSecret
                          ? 'Salvo com segurança (deixe em branco para manter)'
                          : 'Informe o Client Secret'
                      }
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      OAuth Refresh Token
                    </label>
                    <input
                      type="password"
                      autoComplete="new-password"
                      value={gdRefreshToken}
                      onChange={(e) => setGdRefreshToken(e.target.value)}
                      placeholder={
                        overview?.remote.gdrive?.hasRefreshToken
                          ? 'Salvo com segurança (deixe em branco para manter)'
                          : '1//0g...'
                      }
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                    />
                  </div>
                </div>
              ) : (
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Chave JSON da Service Account
                  </label>
                  <textarea
                    rows={4}
                    value={gdServiceAccountJson}
                    onChange={(e) => setGdServiceAccountJson(e.target.value)}
                    placeholder={
                      overview?.remote.gdrive?.hasServiceAccountJson
                        ? 'Chave JSON salva com segurança (deixe em branco para manter ou cole uma nova para substituir)'
                        : '{"type": "service_account", "client_email": "...", "private_key": "-----BEGIN PRIVATE KEY-----..."}'
                    }
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-xs font-mono"
                  />
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    ID da Pasta de Destino (opcional)
                  </label>
                  <input
                    type="text"
                    value={gdFolderId}
                    onChange={(e) => setGdFolderId(e.target.value)}
                    placeholder="Ex.: 1AbCDeFgHiJkLmNoPqRsTuVwXyZ (da URL da pasta)"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    ID do Drive Compartilhado / Shared Drive (opcional)
                  </label>
                  <input
                    type="text"
                    value={gdSharedDriveId}
                    onChange={(e) => setGdSharedDriveId(e.target.value)}
                    placeholder="Opcional — apenas para Google Workspace Shared Drives"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
              </div>
            </div>
          )}

          {/* Microsoft OneDrive / SharePoint Config */}
          {remoteType === 'onedrive' && (
            <div className="space-y-4 pt-3 border-t border-slate-200 dark:border-slate-800">
              <div className="flex items-start gap-2 rounded-lg border border-sky-200/80 dark:border-sky-900/70 bg-sky-50/60 dark:bg-sky-950/30 px-3.5 py-2.5 text-[11px] text-sky-900 dark:text-sky-200 leading-relaxed">
                <Info className="h-3.5 w-3.5 shrink-0 mt-0.5 text-sky-600 dark:text-sky-400" />
                <div>
                  Registre um aplicativo no <strong>Microsoft Entra / Azure Portal</strong> com as permissões{' '}
                  <span className="font-mono">Files.ReadWrite</span> e{' '}
                  <span className="font-mono">offline_access</span>. Use <span className="font-mono">common</span>{' '}
                  para conta pessoal ou informe o <strong>Tenant ID</strong> e (opcionalmente) o{' '}
                  <strong>Drive ID</strong> para bibliotecas SharePoint / Microsoft 365 corporativas.
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Tenant ID (pessoal: common · empresa: UUID do Entra ID)
                  </label>
                  <input
                    type="text"
                    required
                    value={odTenantId}
                    onChange={(e) => setOdTenantId(e.target.value)}
                    placeholder="common"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Application (Client) ID
                  </label>
                  <input
                    type="text"
                    required
                    value={odClientId}
                    onChange={(e) => setOdClientId(e.target.value)}
                    placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Client Secret (opcional para app público)
                  </label>
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={odClientSecret}
                    onChange={(e) => setOdClientSecret(e.target.value)}
                    placeholder={
                      overview?.remote.onedrive?.hasClientSecret
                        ? 'Salvo com segurança (deixe em branco para manter)'
                        : 'Opcional — exigido em aplicativos confidenciais'
                    }
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Refresh Token
                  </label>
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={odRefreshToken}
                    onChange={(e) => setOdRefreshToken(e.target.value)}
                    placeholder={
                      overview?.remote.onedrive?.hasRefreshToken
                        ? 'Salvo com segurança (deixe em branco para manter)'
                        : 'Informe o Refresh Token offline_access'
                    }
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Pasta de Destino no OneDrive
                  </label>
                  <input
                    type="text"
                    value={odFolderPath}
                    onChange={(e) => setOdFolderPath(e.target.value)}
                    placeholder="/SambaGuardBackups"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Drive ID (opcional — SharePoint / OneDrive for Business)
                  </label>
                  <input
                    type="text"
                    value={odDriveId}
                    onChange={(e) => setOdDriveId(e.target.value)}
                    placeholder="Deixe vazio para usar o OneDrive principal da conta"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
              </div>
            </div>
          )}

          {/* Dropbox Config */}
          {remoteType === 'dropbox' && (
            <div className="space-y-4 pt-3 border-t border-slate-200 dark:border-slate-800">
              <div className="flex items-start gap-2 rounded-lg border border-sky-200/80 dark:border-sky-900/70 bg-sky-50/60 dark:bg-sky-950/30 px-3.5 py-2.5 text-[11px] text-sky-900 dark:text-sky-200 leading-relaxed">
                <Info className="h-3.5 w-3.5 shrink-0 mt-0.5 text-sky-600 dark:text-sky-400" />
                <div>
                  No <strong>Dropbox App Console</strong>, habilite{' '}
                  <span className="font-mono">files.content.write</span>,{' '}
                  <span className="font-mono">files.content.read</span> e{' '}
                  <span className="font-mono">account_info.read</span>. Para backups automáticos 24/7 sem
                  expiração, utilize <strong>App Key + App Secret + Refresh Token</strong> (acesso{' '}
                  <span className="font-mono">offline</span>). O upload é feito em blocos de 8 MB sem limite de tamanho.
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    App Key
                  </label>
                  <input
                    type="text"
                    value={dbxAppKey}
                    onChange={(e) => setDbxAppKey(e.target.value)}
                    placeholder="Ex.: a1b2c3d4e5f6g7h"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    App Secret
                  </label>
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={dbxAppSecret}
                    onChange={(e) => setDbxAppSecret(e.target.value)}
                    placeholder={
                      overview?.remote.dropbox?.hasAppSecret
                        ? 'Salvo com segurança (deixe em branco para manter)'
                        : 'Informe o App Secret'
                    }
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Refresh Token (recomendado 24/7)
                  </label>
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={dbxRefreshToken}
                    onChange={(e) => setDbxRefreshToken(e.target.value)}
                    placeholder={
                      overview?.remote.dropbox?.hasRefreshToken
                        ? 'Salvo com segurança (deixe em branco para manter)'
                        : 'Informe o Refresh Token offline'
                    }
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Pasta de Destino no Dropbox
                  </label>
                  <input
                    type="text"
                    value={dbxFolderPath}
                    onChange={(e) => setDbxFolderPath(e.target.value)}
                    placeholder="/SambaGuardBackups"
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
                <div className="md:col-span-2">
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Access Token direto (opcional — alternativa rápida para testes)
                  </label>
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={dbxAccessToken}
                    onChange={(e) => setDbxAccessToken(e.target.value)}
                    placeholder={
                      overview?.remote.dropbox?.hasAccessToken
                        ? 'Salvo com segurança (deixe em branco para manter)'
                        : 'Opcional se já informou App Key + App Secret + Refresh Token'
                    }
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                  />
                </div>
              </div>
            </div>
          )}

          {/* MEGA Config (MEGA S4 Native or MEGA WebDAV/MEGAcmd) */}
          {remoteType === 'mega' && (
            <div className="space-y-4 pt-3 border-t border-slate-200 dark:border-slate-800">
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => setMegaMode('s4')}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium border transition-colors ${
                    megaMode === 's4'
                      ? 'bg-sky-700 text-white border-sky-700'
                      : 'bg-white dark:bg-slate-950 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-700'
                  }`}
                >
                  MEGA S4 Object Storage (Nativo · Recomendado)
                </button>
                <button
                  type="button"
                  onClick={() => setMegaMode('webdav')}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium border transition-colors ${
                    megaMode === 'webdav'
                      ? 'bg-sky-700 text-white border-sky-700'
                      : 'bg-white dark:bg-slate-950 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-700'
                  }`}
                >
                  Conta MEGA Pessoal / Pro (via MEGAcmd WebDAV)
                </button>
              </div>

              <div className="flex items-start gap-2 rounded-lg border border-sky-200/80 dark:border-sky-900/70 bg-sky-50/60 dark:bg-sky-950/30 px-3.5 py-2.5 text-[11px] text-sky-900 dark:text-sky-200 leading-relaxed">
                <Info className="h-3.5 w-3.5 shrink-0 mt-0.5 text-sky-600 dark:text-sky-400" />
                <div>
                  {megaMode === 's4' ? (
                    <>
                      Conecte-se diretamente ao <strong>MEGA S4</strong> com upload Multipart sem limite de
                      tamanho e limpeza automática de cópias antigas. Informe a região (ex.:{' '}
                      <span className="font-mono">eu-central-1</span>, <span className="font-mono">ca-west-1</span>),
                      o bucket e as chaves geradas no painel MEGA S4.
                    </>
                  ) : (
                    <>
                      Para contas MEGA Pessoal/Pro padrão, publique uma pasta com o utilitário oficial{' '}
                      <strong>MEGAcmd</strong> (<span className="font-mono">mega-webdav /Backups</span>) ou{' '}
                      <span className="font-mono">rclone serve webdav</span> em um endereço HTTPS externo e
                      informe a URL abaixo.
                    </>
                  )}
                </div>
              </div>

              {megaMode === 's4' ? (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Região MEGA S4
                    </label>
                    <input
                      type="text"
                      required
                      value={megaS4Region}
                      onChange={(e) => setMegaS4Region(e.target.value)}
                      placeholder="eu-central-1"
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Endpoint personalizado (opcional)
                    </label>
                    <input
                      type="url"
                      value={megaS4Endpoint}
                      onChange={(e) => setMegaS4Endpoint(e.target.value)}
                      placeholder={`Padrão automático: https://s3.${megaS4Region || 'eu-central-1'}.s4.mega.io`}
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Nome do Bucket MEGA S4
                    </label>
                    <input
                      type="text"
                      required
                      value={megaS4Bucket}
                      onChange={(e) => setMegaS4Bucket(e.target.value)}
                      placeholder="sambaguard-backups"
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Prefixo / Pasta no Bucket
                    </label>
                    <input
                      type="text"
                      value={megaS4Prefix}
                      onChange={(e) => setMegaS4Prefix(e.target.value)}
                      placeholder="sambaguard-backups/"
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Access Key ID (MEGA S4)
                    </label>
                    <input
                      type="text"
                      required
                      value={megaS4AccessKeyId}
                      onChange={(e) => setMegaS4AccessKeyId(e.target.value)}
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Secret Access Key (MEGA S4)
                    </label>
                    <input
                      type="password"
                      autoComplete="new-password"
                      value={megaS4SecretKey}
                      onChange={(e) => setMegaS4SecretKey(e.target.value)}
                      placeholder={
                        overview?.remote.mega?.hasS4SecretAccessKey
                          ? 'Salva com segurança (deixe em branco para manter)'
                          : 'Informe a Secret Access Key do MEGA S4'
                      }
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                    />
                  </div>
                </div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="md:col-span-2">
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      URL WebDAV do MEGAcmd / rclone
                    </label>
                    <input
                      type="url"
                      required
                      value={megaWdUrl}
                      onChange={(e) => setMegaWdUrl(e.target.value)}
                      placeholder="https://mega-dav.seudominio.com/SambaGuardBackups"
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Usuário WebDAV (opcional)
                    </label>
                    <input
                      type="text"
                      value={megaWdUser}
                      onChange={(e) => setMegaWdUser(e.target.value)}
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Senha WebDAV (opcional)
                    </label>
                    <input
                      type="password"
                      autoComplete="new-password"
                      value={megaWdPassword}
                      onChange={(e) => setMegaWdPassword(e.target.value)}
                      placeholder={
                        overview?.remote.mega?.hasWebdavPassword
                          ? 'Salva com segurança (deixe em branco para manter)'
                          : 'Informe a senha WebDAV'
                      }
                      className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                    />
                  </div>
                </div>
              )}
            </div>
          )}

          {/* S3 Config */}
          {remoteType === 's3' && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-200 dark:border-slate-800">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Endpoint S3 (opcional para AWS padrão)
                </label>
                <input
                  type="url"
                  value={s3Endpoint}
                  onChange={(e) => setS3Endpoint(e.target.value)}
                  placeholder="https://s3.us-east-1.amazonaws.com ou R2/B2/MinIO"
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Região
                </label>
                <input
                  type="text"
                  value={s3Region}
                  onChange={(e) => setS3Region(e.target.value)}
                  placeholder="us-east-1 ou auto"
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Nome do Bucket
                </label>
                <input
                  type="text"
                  required
                  value={s3Bucket}
                  onChange={(e) => setS3Bucket(e.target.value)}
                  placeholder="meu-bucket-backups"
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Prefixo / Pasta no Bucket
                </label>
                <input
                  type="text"
                  value={s3Prefix}
                  onChange={(e) => setS3Prefix(e.target.value)}
                  placeholder="sambaguard-backups/"
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Access Key ID
                </label>
                <input
                  type="text"
                  required
                  value={s3AccessKeyId}
                  onChange={(e) => setS3AccessKeyId(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Secret Access Key
                </label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={s3SecretKey}
                  onChange={(e) => setS3SecretKey(e.target.value)}
                  placeholder={
                    overview?.remote.s3.hasSecretAccessKey
                      ? 'Salva com segurança (deixe em branco para manter)'
                      : 'Informe a Secret Access Key'
                  }
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <label className="md:col-span-2 flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={s3ForcePathStyle}
                  onChange={(e) => setS3ForcePathStyle(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-sky-600"
                />
                Usar Path-Style URL (recomendado para MinIO, Cloudflare R2 e Backblaze B2)
              </label>
            </div>
          )}

          {/* WebDAV Config */}
          {remoteType === 'webdav' && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-200 dark:border-slate-800">
              <div className="md:col-span-2">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  URL do diretório WebDAV (HTTP/HTTPS)
                </label>
                <input
                  type="url"
                  required
                  value={wdUrl}
                  onChange={(e) => setWdUrl(e.target.value)}
                  placeholder="https://cloud.seudominio.com/remote.php/dav/files/usuario/Backups"
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Usuário WebDAV
                </label>
                <input
                  type="text"
                  value={wdUser}
                  onChange={(e) => setWdUser(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Senha ou App Password
                </label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={wdPassword}
                  onChange={(e) => setWdPassword(e.target.value)}
                  placeholder={
                    overview?.remote.webdav.hasPassword
                      ? 'Salva com segurança (deixe em branco para manter)'
                      : 'Informe a senha'
                  }
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
            </div>
          )}

          {/* Folder / Network Share Config */}
          {remoteType === 'folder' && (
            <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-2">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Caminho da pasta montada ou compartilhamento de rede
              </label>
              <input
                type="text"
                required
                value={folderPath}
                onChange={(e) => setFolderPath(e.target.value)}
                placeholder="/mnt/backups ou \\SERVIDOR\Backups"
                className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm font-mono"
              />
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                Os arquivos são gravados primeiro em arquivo temporário e renomeados atomicamente
                para evitar backups corrompidos em queda de energia ou rede.
              </p>
            </div>
          )}

          {/* HTTP / HTTPS Config */}
          {remoteType === 'http' && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2 border-t border-slate-200 dark:border-slate-800">
              <div className="md:col-span-2">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  URL de destino (HTTP/HTTPS)
                </label>
                <input
                  type="url"
                  required
                  value={httpUrl}
                  onChange={(e) => setHttpUrl(e.target.value)}
                  placeholder="https://backup.seudominio.com/upload/"
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Método HTTP
                </label>
                <select
                  value={httpMethod}
                  onChange={(e) => setHttpMethod(e.target.value === 'POST' ? 'POST' : 'PUT')}
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                >
                  <option value="PUT">PUT (streaming)</option>
                  <option value="POST">POST (streaming)</option>
                </select>
              </div>
              <div className="md:col-span-3">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Token Bearer (enviado em Authorization: Bearer ...)
                </label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={httpToken}
                  onChange={(e) => setHttpToken(e.target.value)}
                  placeholder={
                    overview?.remote.http.hasBearerToken
                      ? 'Salvo com segurança (deixe em branco para manter)'
                      : 'Opcional'
                  }
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
            </div>
          )}

          {/* Retention & Include Files */}
          {remoteType !== 'none' && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2 border-t border-slate-200 dark:border-slate-800">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Retenção remota (manter últimas N cópias)
                </label>
                <input
                  type="number"
                  min={1}
                  max={100}
                  value={remoteRetention}
                  onChange={(e) => setRemoteRetention(Number(e.target.value))}
                  className="mt-1 block w-36 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm tabular-nums"
                />
              </div>
              <label className="flex items-center gap-2.5 text-xs text-slate-700 dark:text-slate-300 pt-5">
                <input
                  type="checkbox"
                  checked={remoteIncludeFiles}
                  onChange={(e) => setRemoteIncludeFiles(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-sky-600"
                />
                Incluir arquivos dos compartilhamentos no envio remoto
              </label>
            </div>
          )}

          {/* Inline Action Feedback (always visible directly above the buttons) */}
          {remoteActionFeedback && (
            <div
              role="status"
              aria-live="polite"
              className={`flex items-start justify-between gap-3 rounded-xl border px-4 py-3 text-xs ${
                remoteActionFeedback.kind === 'ok'
                  ? 'border-emerald-200 dark:border-emerald-900/70 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300'
                  : remoteActionFeedback.kind === 'err'
                    ? 'border-red-200 dark:border-red-900/70 bg-red-50 dark:bg-red-950/40 text-red-700 dark:text-red-300'
                    : 'border-sky-200 dark:border-sky-900/70 bg-sky-50 dark:bg-sky-950/40 text-sky-800 dark:text-sky-300'
              }`}
            >
              <div className="flex items-start gap-2.5">
                {remoteActionFeedback.kind === 'ok' ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" />
                ) : remoteActionFeedback.kind === 'err' ? (
                  <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                ) : (
                  <RefreshCw className="h-4 w-4 shrink-0 mt-0.5 animate-spin" />
                )}
                <span className="leading-relaxed font-medium">{remoteActionFeedback.text}</span>
              </div>
              <span className="shrink-0 text-[10px] opacity-75 tabular-nums pt-0.5">
                {remoteActionFeedback.at}
              </span>
            </div>
          )}

          {/* Admin Identity Confirmation for Saving Remote Credentials */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/50 px-4 py-3 flex flex-col sm:flex-row sm:items-center gap-2.5">
            <label
              htmlFor="backup-remote-reauth"
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 whitespace-nowrap"
            >
              <KeyRound className="h-3.5 w-3.5 text-sky-700 dark:text-sky-400" />
              Confirmar identidade para salvar destino:
            </label>
            <input
              id="backup-remote-reauth"
              type="password"
              autoComplete="current-password"
              value={remoteReauth}
              onChange={(e) => setRemoteReauth(e.target.value)}
              placeholder={
                user?.twoFactorEnabled
                  ? 'Sua senha atual ou código 2FA (6 dígitos)'
                  : 'Digite sua senha atual de administrador'
              }
              className="w-full sm:max-w-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs text-slate-900 dark:text-slate-100"
            />
          </div>

          {/* Action Buttons */}
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2.5">
              {remoteType !== 'none' && (
                <button
                  type="button"
                  disabled={remoteTesting || remoteSaving || remotePushing}
                  onClick={() => void handleTestRemote()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-60 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200"
                >
                  {remoteTesting ? (
                    <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Play className="h-3.5 w-3.5" />
                  )}
                  {remoteTesting ? 'Testando conexão...' : 'Testar conexão'}
                </button>
              )}

              {overview?.remote.type !== 'none' && (
                <button
                  type="button"
                  disabled={remotePushing || remoteTesting || remoteSaving}
                  onClick={() => void handlePushRemoteNow()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 disabled:opacity-60 px-3.5 py-2 text-xs font-medium text-white"
                >
                  {remotePushing ? (
                    <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <CloudUpload className="h-3.5 w-3.5" />
                  )}
                  {remotePushing ? 'Enviando backup...' : 'Enviar backup agora'}
                </button>
              )}
            </div>

            <button
              type="submit"
              disabled={remoteSaving || remoteTesting || remotePushing}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-60 px-4 py-2 text-xs font-medium text-white"
            >
              {remoteSaving ? (
                <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Save className="h-3.5 w-3.5" />
              )}
              {remoteSaving ? 'Salvando...' : 'Salvar destino'}
            </button>
          </div>
        </form>
      )}

      {/* TAB 3: PROGRAMADO E CÓPIAS NO SERVIDOR */}
      {activeTab === 'schedule' && (
        <div className="space-y-6">
          {/* Schedule Configuration Card */}
          <form
            onSubmit={handleSaveSchedule}
            className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-6 space-y-5"
          >
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  Agendador Automático (24/7 no Servidor)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Executa em segundo plano mesmo sem ninguém conectado ao navegador, rotacionando
                  cópias antigas automaticamente.
                </p>
              </div>
              <label className="inline-flex items-center gap-2.5 text-xs font-semibold text-slate-800 dark:text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={schedEnabled}
                  onChange={(e) => setSchedEnabled(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-sky-600"
                />
                Agendamento ativo
              </label>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Frequência
                </label>
                <select
                  value={schedFreq}
                  onChange={(e) => setSchedFreq(e.target.value as BackupScheduleFrequency)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm"
                >
                  <option value="daily">Diário (horário fixo)</option>
                  <option value="weekly">Semanal (dias + horário)</option>
                  <option value="interval">Por intervalo (a cada X horas)</option>
                </select>
              </div>

              {schedFreq !== 'interval' ? (
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Horário de execução
                  </label>
                  <input
                    type="time"
                    value={schedTime}
                    onChange={(e) => setSchedTime(e.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm tabular-nums"
                  />
                </div>
              ) : (
                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Intervalo (horas, 1 a 168)
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={168}
                    value={schedIntervalHours}
                    onChange={(e) => setSchedIntervalHours(Number(e.target.value))}
                    className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm tabular-nums"
                  />
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Manter últimas N cópias locais
                </label>
                <input
                  type="number"
                  min={1}
                  max={100}
                  value={schedLocalRetention}
                  onChange={(e) => setSchedLocalRetention(Number(e.target.value))}
                  className="mt-1 block w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-2 text-sm tabular-nums"
                />
              </div>
            </div>

            {schedFreq === 'weekly' && (
              <div>
                <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Dias da semana
                </span>
                <div className="flex flex-wrap gap-2">
                  {WEEKDAYS.map((d) => {
                    const active = schedDays.includes(d.value);
                    return (
                      <button
                        key={d.value}
                        type="button"
                        onClick={() => toggleWeekday(d.value)}
                        className={`rounded-lg px-3 py-1.5 text-xs font-medium border transition-colors ${
                          active
                            ? 'bg-sky-700 text-white border-sky-700'
                            : 'bg-white dark:bg-slate-950 text-slate-700 dark:text-slate-300 border-slate-300 dark:border-slate-700'
                        }`}
                      >
                        {d.label}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Default Backup Encryption Password */}
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs">
                  <div className="font-semibold text-slate-900 dark:text-white flex items-center gap-1.5">
                    <Lock className="h-3.5 w-3.5 text-emerald-600" />
                    Senha Padrão de Criptografia (AES-256-GCM)
                  </div>
                  <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                    Protege automaticamente todos os backups agendados e envios para a nuvem.
                  </div>
                </div>
                {overview?.schedule.hasDefaultPassword && (
                  <label className="inline-flex items-center gap-1.5 text-xs text-red-600 dark:text-red-400 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={schedClearDefaultPwd}
                      onChange={(e) => setSchedClearDefaultPwd(e.target.checked)}
                      className="h-3.5 w-3.5 rounded"
                    />
                    Remover senha padrão
                  </label>
                )}
              </div>

              {!schedClearDefaultPwd && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={schedDefaultPwd}
                    onChange={(e) => setSchedDefaultPwd(e.target.value)}
                    placeholder={
                      overview?.schedule.hasDefaultPassword
                        ? 'Senha salva com segurança (digite para trocar)'
                        : 'Nova senha padrão (mín. 4 caracteres)'
                    }
                    className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                  />
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={schedDefaultPwdConfirm}
                    onChange={(e) => setSchedDefaultPwdConfirm(e.target.value)}
                    placeholder="Confirmar nova senha padrão"
                    className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                  />
                </div>
              )}
            </div>

            <div className="flex flex-wrap gap-6 text-xs text-slate-700 dark:text-slate-300">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={schedIncludeFiles}
                  onChange={(e) => setSchedIncludeFiles(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-sky-600"
                />
                Incluir arquivos dos compartilhamentos
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={schedPushRemote}
                  onChange={(e) => setSchedPushRemote(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-sky-600"
                />
                Enviar automaticamente para o destino remoto após concluir
              </label>
            </div>

            <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
              <div className="text-xs text-slate-500 dark:text-slate-400">
                {overview?.schedule.nextRunAt
                  ? `Próxima execução prevista: ${formatDateTime(overview.schedule.nextRunAt)}`
                  : 'Agendamento pausado.'}
              </div>
              <button
                type="submit"
                disabled={schedSaving}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-60 px-4 py-2 text-xs font-medium text-white"
              >
                <Save className="h-3.5 w-3.5" />
                {schedSaving ? 'Salvando...' : 'Salvar agendamento'}
              </button>
            </div>
          </form>

          {/* Local Copies Stored on Server */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                  Cópias Locais no Servidor
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Armazenadas em pasta dedicada com limpeza automática das cópias excedentes.
                </p>
              </div>
              <button
                type="button"
                disabled={localCreating}
                onClick={() => void handleCreateLocalNow()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 disabled:opacity-60 px-3.5 py-2 text-xs font-medium text-white self-start sm:self-auto"
              >
                <Archive className="h-3.5 w-3.5" />
                {localCreating ? 'Gerando cópia...' : 'Criar cópia local agora'}
              </button>
            </div>

            {/* Inline 1-Click Local Restore Confirmation Panel */}
            {localRestoreTarget && (
              <div className="px-6 py-4 bg-amber-50/80 dark:bg-amber-950/30 border-b border-amber-200 dark:border-amber-900 space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="text-xs">
                    <div className="font-semibold text-slate-900 dark:text-white">
                      Restaurar cópia local: {localRestoreTarget.filename}
                    </div>
                    <p className="text-slate-600 dark:text-slate-300 mt-0.5">
                      A troca será feita atomicamente com validação de integridade e reversão
                      automática em caso de erro.
                    </p>
                  </div>
                </div>

                {localRestoreTarget.encrypted && (
                  <div>
                    <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                      Senha do backup (deixe em branco para usar a senha padrão salva no servidor)
                    </label>
                    <input
                      type="password"
                      value={localRestorePwd}
                      onChange={(e) => setLocalRestorePwd(e.target.value)}
                      placeholder="Senha padrão ou personalizada"
                      className="mt-1 block w-full max-w-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-sm"
                    />
                  </div>
                )}

                <div>
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Confirme sua identidade de administrador (obrigatório)
                  </label>
                  <input
                    type="password"
                    autoComplete="current-password"
                    value={localRestoreReauth}
                    onChange={(e) => setLocalRestoreReauth(e.target.value)}
                    placeholder={
                      user?.twoFactorEnabled
                        ? 'Sua senha atual ou código 2FA (6 dígitos)'
                        : 'Sua senha atual do painel'
                    }
                    className="mt-1 block w-full max-w-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-sm"
                  />
                </div>

                <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={localRestorePreserveUsers}
                    onChange={(e) => setLocalRestorePreserveUsers(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-300 text-sky-600"
                  />
                  Manter usuários atuais do painel
                </label>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={localRestoreBusy || !localRestoreReauth.trim()}
                    onClick={() => void handleLocalRestoreCommit()}
                    className="rounded-lg bg-red-600 hover:bg-red-700 disabled:opacity-60 px-3.5 py-1.5 text-xs font-medium text-white"
                  >
                    {localRestoreBusy ? 'Restaurando...' : 'Confirmar restauração'}
                  </button>
                  <button
                    type="button"
                    disabled={localRestoreBusy}
                    onClick={() => {
                      setLocalRestoreTarget(null);
                      setLocalRestorePwd('');
                      setLocalRestoreReauth('');
                    }}
                    className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Cancelar
                  </button>
                </div>
              </div>
            )}

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                  <tr>
                    <th className="px-6 py-3 font-medium">Arquivo</th>
                    <th className="px-4 py-3 font-medium">Criado em</th>
                    <th className="px-4 py-3 font-medium">Tamanho</th>
                    <th className="px-4 py-3 font-medium">Proteção</th>
                    <th className="px-6 py-3 font-medium text-right">Ações</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {(overview?.localBackups ?? []).length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-6 py-8 text-center text-slate-500">
                        Nenhuma cópia local encontrada no servidor.
                      </td>
                    </tr>
                  ) : (
                    overview!.localBackups.map((item) => (
                      <tr key={item.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                        <td className="px-6 py-3 font-mono text-slate-900 dark:text-white">
                          {item.filename}
                        </td>
                        <td className="px-4 py-3 text-slate-600 dark:text-slate-300 tabular-nums whitespace-nowrap">
                          {formatDateTime(item.createdAt)}
                        </td>
                        <td className="px-4 py-3 text-slate-600 dark:text-slate-300 tabular-nums whitespace-nowrap">
                          {formatBytes(item.sizeBytes)}
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          {item.encrypted ? (
                            <span className="inline-flex items-center gap-1 rounded-md bg-emerald-100 dark:bg-emerald-900/40 text-emerald-700 dark:text-emerald-300 px-2 py-0.5 text-[11px] font-medium">
                              <Lock className="h-3 w-3" /> AES-256-GCM
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 rounded-md bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 px-2 py-0.5 text-[11px] font-medium">
                              <LockOpen className="h-3 w-3" /> ZIP padrão
                            </span>
                          )}
                        </td>
                        <td className="px-6 py-3 text-right whitespace-nowrap">
                          {confirmDeleteLocalId === item.id ? (
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => void handleDeleteLocal(item.id)}
                                className="rounded-md bg-red-600 hover:bg-red-700 px-2.5 py-1 text-[11px] font-medium text-white"
                              >
                                Confirmar exclusão
                              </button>
                              <button
                                type="button"
                                onClick={() => setConfirmDeleteLocalId(null)}
                                className="rounded-md border border-slate-300 dark:border-slate-700 px-2 py-1 text-[11px] font-medium text-slate-600 dark:text-slate-300"
                              >
                                Cancelar
                              </button>
                            </div>
                          ) : (
                            <div className="inline-flex items-center gap-2">
                              <button
                                type="button"
                                onClick={() =>
                                  void triggerNativeTicketDownload({
                                    mode: 'local',
                                    localBackupId: item.id,
                                  }).catch((err) =>
                                    setFeedback({
                                      kind: 'err',
                                      text:
                                        err instanceof Error ? err.message : 'Erro ao baixar cópia.',
                                    })
                                  )
                                }
                                className="inline-flex items-center gap-1 rounded-md border border-slate-300 dark:border-slate-700 px-2.5 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                              >
                                <Download className="h-3 w-3" />
                                Baixar
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  setLocalRestoreTarget(item);
                                  setLocalRestorePwd('');
                                  setLocalRestoreReauth('');
                                  setLocalRestorePreserveUsers(true);
                                }}
                                className="inline-flex items-center gap-1 rounded-md border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 px-2.5 py-1 text-[11px] font-medium text-amber-800 dark:text-amber-300 hover:bg-amber-100 dark:hover:bg-amber-900/50"
                              >
                                <RotateCcw className="h-3 w-3" />
                                Restaurar
                              </button>
                              <button
                                type="button"
                                onClick={() => setConfirmDeleteLocalId(item.id)}
                                className="inline-flex items-center gap-1 rounded-md border border-red-200 dark:border-red-900 px-2 py-1 text-[11px] font-medium text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40"
                                aria-label={`Excluir ${item.filename}`}
                              >
                                <Trash2 className="h-3 w-3" />
                              </button>
                            </div>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Execution History Table */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
              <History className="h-4 w-4 text-slate-500" />
              <h3 className="text-base font-semibold text-slate-900 dark:text-white">
                Histórico de Execuções
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800">
                  <tr>
                    <th className="px-6 py-3 font-medium">Data / Hora</th>
                    <th className="px-4 py-3 font-medium">Tipo</th>
                    <th className="px-4 py-3 font-medium">Destino</th>
                    <th className="px-4 py-3 font-medium">Tamanho</th>
                    <th className="px-4 py-3 font-medium">Duração</th>
                    <th className="px-6 py-3 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {(overview?.history ?? []).length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-6 py-8 text-center text-slate-500">
                        Nenhuma execução registrada até o momento.
                      </td>
                    </tr>
                  ) : (
                    overview!.history.slice(0, 30).map((h) => (
                      <tr key={h.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                        <td className="px-6 py-3 text-slate-700 dark:text-slate-300 tabular-nums whitespace-nowrap">
                          {formatDateTime(h.finishedAt)}
                        </td>
                        <td className="px-4 py-3 font-medium text-slate-900 dark:text-white whitespace-nowrap">
                          {historyKindLabel(h.kind)}
                        </td>
                        <td className="px-4 py-3 text-slate-600 dark:text-slate-300 max-w-xs truncate">
                          {h.destination}
                        </td>
                        <td className="px-4 py-3 text-slate-600 dark:text-slate-300 tabular-nums whitespace-nowrap">
                          {formatBytes(h.sizeBytes)}
                        </td>
                        <td className="px-4 py-3 text-slate-600 dark:text-slate-300 tabular-nums whitespace-nowrap">
                          {formatDuration(h.durationMs)}
                        </td>
                        <td className="px-6 py-3">
                          <span
                            className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-medium ${
                              h.status === 'success'
                                ? 'bg-emerald-100 dark:bg-emerald-900/40 text-emerald-700 dark:text-emerald-300'
                                : 'bg-red-100 dark:bg-red-900/40 text-red-700 dark:text-red-300'
                            }`}
                            title={h.message}
                          >
                            {h.status === 'success' ? 'Sucesso' : 'Erro'}
                          </span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
