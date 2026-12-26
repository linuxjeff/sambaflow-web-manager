import fs from 'node:fs';
import express, { Router } from 'express';
import type {
  BackupOverviewResponse,
  BackupRemoteType,
  BackupScheduleFrequency,
} from '../../shared/types.ts';
import { requireReauth } from '../auth/reauth.ts';
import { type AuthedRequest, requireAuth, requirePermission } from '../auth/session.ts';
import { checkSlidingRateLimit } from '../auth/totp.ts';
import {
  commitRestore,
  consumeDownloadTicket,
  createDownloadTicket,
  createLocalBackupFile,
  deleteRestoreUpload,
  getBackupInventory,
  getRestoreUploadStatus,
  initRestoreUpload,
  inspectRestoreUpload,
  runRemotePushBackup,
  streamBackupArchiveToWritable,
  writeRestoreChunk,
} from '../backup/backupEngine.ts';
import {
  appendBackupHistory,
  deleteLocalBackup,
  getDefaultBackupPassword,
  listLocalBackups,
  loadBackupConfig,
  loadBackupHistory,
  resolveLocalBackupPath,
  toPublicRemoteConfig,
  toPublicScheduleConfig,
  updateBackupConfig,
  type StoredRemoteConfig,
} from '../backup/backupStorage.ts';
import {
  assertSafeExternalUrl,
  type RemoteSecretOverrides,
  testRemoteDestination,
  validateFolderDestinationPath,
} from '../backup/remoteTransport.ts';
import { BackupDecryptionError, encryptStoredSecret } from '../backup/streamCrypto.ts';
import { serverConfig } from '../config.ts';
import { logEngine } from '../samba/logWatcher.ts';

export const backupRouter = Router();

const ALLOWED_REMOTE_TYPES = new Set<BackupRemoteType>([
  'none',
  'gdrive',
  'onedrive',
  'dropbox',
  'mega',
  's3',
  'webdav',
  'folder',
  'http',
]);
const ALLOWED_FREQUENCIES = new Set<BackupScheduleFrequency>(['daily', 'weekly', 'interval']);
const TIME_RE = /^([01]\d|2[0-3]):([0-5]\d)$/;
const GDRIVE_ID_RE = /^[a-zA-Z0-9_-]{3,128}$/;
const ONEDRIVE_TENANT_RE = /^[a-zA-Z0-9.-]{1,100}$/;
const ONEDRIVE_DRIVE_ID_RE = /^[a-zA-Z0-9!._-]{2,128}$/;
const MEGA_REGION_RE = /^[a-z0-9-]{2,40}$/;
const BACKUP_RATE_WINDOW_MS = 5 * 60 * 1000;

function enforceBackupRateLimit(
  req: AuthedRequest,
  res: express.Response,
  bucket: string,
  maxAttempts: number
): boolean {
  const key = `backup:${bucket}:${req.user?.id ?? req.ip ?? 'unknown'}`;
  const rate = checkSlidingRateLimit(key, maxAttempts, BACKUP_RATE_WINDOW_MS);
  if (!rate.allowed) {
    res.setHeader('Retry-After', String(rate.retryAfterSeconds));
    res.status(429).json({
      error: `Muitas solicitações para esta operação de backup. Aguarde ${rate.retryAfterSeconds}s e tente novamente.`,
      code: 'RATE_LIMITED',
    });
    return false;
  }
  return true;
}

// --- 1. Native Streaming Download via Short-Lived Single-Use Ticket (no session token in URL) ---

backupRouter.get('/download/:ticket', async (req, res) => {
  const ticket = consumeDownloadTicket(String(req.params.ticket || ''));
  if (!ticket) {
    res.status(401).json({
      error: 'Ticket de download inválido, expirado ou já utilizado. Solicite um novo download.',
    });
    return;
  }

  const safeHeaderFilename = ticket.filename.replace(/[^a-zA-Z0-9._-]/g, '_');
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Disposition', `attachment; filename="${safeHeaderFilename}"`);
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  const startedAt = new Date();

  if (ticket.mode === 'local' && ticket.localBackupId) {
    try {
      const fullPath = resolveLocalBackupPath(ticket.localBackupId);
      const stat = await fs.promises.stat(fullPath);
      res.setHeader('Content-Length', String(stat.size));
      const rs = fs.createReadStream(fullPath, { highWaterMark: 64 * 1024 });
      rs.on('error', () => {
        if (!res.headersSent) {
          res.status(500).json({ error: 'Erro ao ler cópia local para download.' });
        } else {
          res.end();
        }
      });
      rs.pipe(res);
      logEngine.record({
        source: 'panel',
        level: 'audit',
        username: ticket.username,
        action: 'backup.local_downloaded',
        message: `Cópia local "${ticket.filename}" baixada pelo administrador.`,
      });
    } catch (err) {
      if (!res.headersSent) {
        res.status(404).json({
          error: err instanceof Error ? err.message : 'Cópia local não encontrada.',
        });
      }
    }
    return;
  }

  // Streaming backup directly into HTTP response without buffering full ZIP in RAM
  try {
    const { bytesWritten } = await streamBackupArchiveToWritable(res, {
      encrypt: ticket.encrypt,
      password: ticket.password || undefined,
      includeShareFiles: ticket.includeShareFiles,
    });

    const finishedAt = new Date();
    appendBackupHistory({
      startedAt: startedAt.toISOString(),
      finishedAt: finishedAt.toISOString(),
      durationMs: finishedAt.getTime() - startedAt.getTime(),
      kind: 'manual-download',
      destination: `Download navegador (${ticket.filename})`,
      sizeBytes: bytesWritten,
      encrypted: ticket.encrypt,
      status: 'success',
      message: `Backup manual em streaming concluído (${ticket.encrypt ? 'AES-256-GCM' : 'ZIP sem criptografia'}).`,
      triggeredBy: ticket.username,
    });

    logEngine.record({
      source: 'panel',
      level: 'audit',
      username: ticket.username,
      action: 'backup.manual_downloaded',
      message: `Backup em streaming baixado (${ticket.filename}, ${bytesWritten} bytes, ${ticket.encrypt ? 'criptografado' : 'sem criptografia'}).`,
    });
  } catch (err) {
    const finishedAt = new Date();
    appendBackupHistory({
      startedAt: startedAt.toISOString(),
      finishedAt: finishedAt.toISOString(),
      durationMs: finishedAt.getTime() - startedAt.getTime(),
      kind: 'manual-download',
      destination: 'Download navegador',
      sizeBytes: 0,
      encrypted: ticket.encrypt,
      status: 'error',
      message: err instanceof Error ? err.message : 'Erro durante geração em streaming do backup.',
      triggeredBy: ticket.username,
    });
    if (!res.headersSent) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Erro ao gerar backup em streaming.',
      });
    } else {
      res.destroy();
    }
  }
});

// --- All administrative backup routes below require authentication + rbac:manage ---
backupRouter.use(requireAuth, requirePermission('rbac:manage'));

backupRouter.get('/overview', (_req, res) => {
  const cfg = loadBackupConfig();
  const payload: BackupOverviewResponse = {
    inventory: getBackupInventory(),
    remote: toPublicRemoteConfig(cfg.remote),
    schedule: toPublicScheduleConfig(cfg.schedule),
    localBackups: listLocalBackups(),
    history: loadBackupHistory(),
    hasEncryptionKeyEnv: serverConfig.hasBackupEncryptionKeyEnv,
  };
  res.json(payload);
});

backupRouter.post('/download-ticket', (req: AuthedRequest, res) => {
  if (!enforceBackupRateLimit(req, res, 'download-ticket', 20)) return;
  try {
    const mode: 'stream' | 'local' = req.body?.mode === 'local' ? 'local' : 'stream';
    const encrypt = Boolean(req.body?.encrypt);
    const useDefaultPassword = Boolean(req.body?.useDefaultPassword);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const includeShareFiles = req.body?.includeShareFiles !== false;
    const localBackupId =
      typeof req.body?.localBackupId === 'string' ? req.body.localBackupId : undefined;

    const issued = createDownloadTicket({
      userId: req.user!.id,
      username: req.user!.username,
      mode,
      encrypt,
      password,
      useDefaultPassword,
      includeShareFiles,
      localBackupId,
    });

    res.json({
      ...issued,
      downloadUrl: `/api/backup/download/${issued.ticket}`,
    });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Não foi possível emitir o ticket de download.',
    });
  }
});

// --- 2. Chunked Restore Upload & Validation ---

backupRouter.post('/restore/init', async (req: AuthedRequest, res) => {
  if (!enforceBackupRateLimit(req, res, 'restore-init', 10)) return;
  try {
    const filename = typeof req.body?.filename === 'string' ? req.body.filename : 'backup.zip';
    const totalSize = Number(req.body?.totalSize);
    const result = await initRestoreUpload({
      ownerUserId: req.user!.id,
      filename,
      totalSize,
    });
    res.status(201).json(result);
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Falha ao iniciar envio de restauração.',
    });
  }
});

backupRouter.get('/restore/status/:uploadId', (req: AuthedRequest, res) => {
  const status = getRestoreUploadStatus(String(req.params.uploadId || ''), req.user!.id);
  if (!status) {
    res.status(404).json({ error: 'Sessão de envio não encontrada ou expirada.' });
    return;
  }
  res.json(status);
});

backupRouter.put(
  '/restore/chunk/:uploadId',
  express.raw({ type: 'application/octet-stream', limit: '17mb' }),
  async (req: AuthedRequest, res) => {
    try {
      const uploadId = String(req.params.uploadId || '');
      const offset = Number(req.headers['x-chunk-offset']);
      const data = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
      const result = await writeRestoreChunk({
        uploadId,
        ownerUserId: req.user!.id,
        offset,
        data,
      });
      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Falha ao gravar bloco da restauração.',
      });
    }
  }
);

backupRouter.post('/restore/inspect/:uploadId', async (req: AuthedRequest, res) => {
  if (!enforceBackupRateLimit(req, res, 'restore-inspect', 20)) return;
  try {
    const uploadId = String(req.params.uploadId || '');
    const password = typeof req.body?.password === 'string' ? req.body.password : undefined;
    const result = await inspectRestoreUpload({
      uploadId,
      ownerUserId: req.user!.id,
      password,
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Falha ao inspecionar arquivo de backup.',
    });
  }
});

backupRouter.post('/restore/commit/:uploadId', async (req: AuthedRequest, res) => {
  if (!requireReauth(req, res, 'restaurar backup enviado')) return;
  try {
    const uploadId = String(req.params.uploadId || '');
    const password = typeof req.body?.password === 'string' ? req.body.password : undefined;
    const preserveCurrentUsers = req.body?.preserveCurrentUsers !== false;
    const result = await commitRestore({
      uploadId,
      password,
      preserveCurrentUsers,
      currentUser: req.user!,
      currentSessionTokenId: req.sessionTokenId,
    });
    res.json(result);
  } catch (err) {
    const status = err instanceof BackupDecryptionError ? 422 : 400;
    res.status(status).json({
      error: err instanceof Error ? err.message : 'Falha ao restaurar o backup.',
      code: err instanceof BackupDecryptionError ? err.code : undefined,
    });
  }
});

backupRouter.delete('/restore/:uploadId', async (req: AuthedRequest, res) => {
  await deleteRestoreUpload(String(req.params.uploadId || ''), req.user!.id);
  res.json({ ok: true });
});

// --- 3. Remote Destinations (Google Drive, OneDrive, Dropbox, MEGA, S3, WebDAV, Folder, HTTP) ---

async function buildMergedRemoteConfig(
  current: StoredRemoteConfig,
  body: Record<string, unknown>
): Promise<{
  next: StoredRemoteConfig;
  rawOverrides: RemoteSecretOverrides;
}> {
  const type = String(body?.type ?? current.type) as BackupRemoteType;
  if (!ALLOWED_REMOTE_TYPES.has(type)) {
    throw new Error('Tipo de destino remoto inválido.');
  }

  const retentionCount = Number(body?.retentionCount ?? current.retentionCount);
  if (!Number.isInteger(retentionCount) || retentionCount < 1 || retentionCount > 100) {
    throw new Error('Retenção remota deve ser um número inteiro entre 1 e 100 cópias.');
  }

  const includeShareFiles =
    body?.includeShareFiles !== undefined
      ? Boolean(body.includeShareFiles)
      : current.includeShareFiles;

  const gdriveIn = (
    body?.gdrive && typeof body.gdrive === 'object' ? body.gdrive : {}
  ) as Record<string, unknown>;
  const onedriveIn = (
    body?.onedrive && typeof body.onedrive === 'object' ? body.onedrive : {}
  ) as Record<string, unknown>;
  const dropboxIn = (
    body?.dropbox && typeof body.dropbox === 'object' ? body.dropbox : {}
  ) as Record<string, unknown>;
  const megaIn = (
    body?.mega && typeof body.mega === 'object' ? body.mega : {}
  ) as Record<string, unknown>;
  const s3In = (body?.s3 && typeof body.s3 === 'object' ? body.s3 : {}) as Record<string, unknown>;
  const webdavIn = (
    body?.webdav && typeof body.webdav === 'object' ? body.webdav : {}
  ) as Record<string, unknown>;
  const folderIn = (
    body?.folder && typeof body.folder === 'object' ? body.folder : {}
  ) as Record<string, unknown>;
  const httpIn = (
    body?.http && typeof body.http === 'object' ? body.http : {}
  ) as Record<string, unknown>;

  const next: StoredRemoteConfig = {
    type,
    retentionCount,
    includeShareFiles,
    gdrive: {
      authMode:
        gdriveIn.authMode === 'service_account'
          ? 'service_account'
          : gdriveIn.authMode === 'oauth'
            ? 'oauth'
            : current.gdrive.authMode,
      clientId: String(gdriveIn.clientId ?? current.gdrive.clientId ?? '').trim(),
      clientSecretEnc: current.gdrive.clientSecretEnc,
      refreshTokenEnc: current.gdrive.refreshTokenEnc,
      serviceAccountJsonEnc: current.gdrive.serviceAccountJsonEnc,
      folderId: String(gdriveIn.folderId ?? current.gdrive.folderId ?? '').trim(),
      sharedDriveId: String(gdriveIn.sharedDriveId ?? current.gdrive.sharedDriveId ?? '').trim(),
    },
    onedrive: {
      tenantId:
        String(onedriveIn.tenantId ?? current.onedrive.tenantId ?? 'common').trim() || 'common',
      clientId: String(onedriveIn.clientId ?? current.onedrive.clientId ?? '').trim(),
      clientSecretEnc: current.onedrive.clientSecretEnc,
      refreshTokenEnc: current.onedrive.refreshTokenEnc,
      folderPath:
        String(onedriveIn.folderPath ?? current.onedrive.folderPath ?? '/SambaGuardBackups').trim() ||
        '/SambaGuardBackups',
      driveId: String(onedriveIn.driveId ?? current.onedrive.driveId ?? '').trim(),
    },
    dropbox: {
      appKey: String(dropboxIn.appKey ?? current.dropbox.appKey ?? '').trim(),
      appSecretEnc: current.dropbox.appSecretEnc,
      refreshTokenEnc: current.dropbox.refreshTokenEnc,
      accessTokenEnc: current.dropbox.accessTokenEnc,
      folderPath:
        String(dropboxIn.folderPath ?? current.dropbox.folderPath ?? '/SambaGuardBackups').trim() ||
        '/SambaGuardBackups',
    },
    mega: {
      mode:
        megaIn.mode === 'webdav' ? 'webdav' : megaIn.mode === 's4' ? 's4' : current.mega.mode,
      s4Region:
        String(megaIn.s4Region ?? current.mega.s4Region ?? 'eu-central-1').trim().toLowerCase() ||
        'eu-central-1',
      s4Endpoint: String(megaIn.s4Endpoint ?? current.mega.s4Endpoint ?? '').trim(),
      s4Bucket: String(megaIn.s4Bucket ?? current.mega.s4Bucket ?? '').trim(),
      s4Prefix: String(megaIn.s4Prefix ?? current.mega.s4Prefix ?? 'sambaguard-backups/').trim(),
      s4AccessKeyId: String(megaIn.s4AccessKeyId ?? current.mega.s4AccessKeyId ?? '').trim(),
      s4SecretAccessKeyEnc: current.mega.s4SecretAccessKeyEnc,
      webdavUrl: String(megaIn.webdavUrl ?? current.mega.webdavUrl ?? '').trim(),
      webdavUsername: String(megaIn.webdavUsername ?? current.mega.webdavUsername ?? '').trim(),
      webdavPasswordEnc: current.mega.webdavPasswordEnc,
    },
    s3: {
      endpoint: String(s3In.endpoint ?? current.s3.endpoint ?? '').trim(),
      region: String(s3In.region ?? current.s3.region ?? 'us-east-1').trim() || 'us-east-1',
      bucket: String(s3In.bucket ?? current.s3.bucket ?? '').trim(),
      prefix: String(s3In.prefix ?? current.s3.prefix ?? '').trim(),
      accessKeyId: String(s3In.accessKeyId ?? current.s3.accessKeyId ?? '').trim(),
      secretAccessKeyEnc: current.s3.secretAccessKeyEnc,
      forcePathStyle:
        s3In.forcePathStyle !== undefined
          ? Boolean(s3In.forcePathStyle)
          : current.s3.forcePathStyle,
    },
    webdav: {
      url: String(webdavIn.url ?? current.webdav.url ?? '').trim(),
      username: String(webdavIn.username ?? current.webdav.username ?? '').trim(),
      passwordEnc: current.webdav.passwordEnc,
    },
    folder: {
      path: String(folderIn.path ?? current.folder.path ?? '').trim(),
    },
    http: {
      url: String(httpIn.url ?? current.http.url ?? '').trim(),
      method: httpIn.method === 'POST' ? 'POST' : httpIn.method === 'PUT' ? 'PUT' : current.http.method,
      bearerTokenEnc: current.http.bearerTokenEnc,
    },
    updatedAt: new Date().toISOString(),
  };

  const rawOverrides: RemoteSecretOverrides = {};

  // Google Drive secrets
  if (typeof gdriveIn.clientSecret === 'string' && gdriveIn.clientSecret.trim().length > 0) {
    const val = gdriveIn.clientSecret.trim();
    next.gdrive.clientSecretEnc = encryptStoredSecret(val);
    rawOverrides.gdriveClientSecret = val;
  } else if (gdriveIn.clearClientSecret === true) {
    next.gdrive.clientSecretEnc = '';
  }

  if (typeof gdriveIn.refreshToken === 'string' && gdriveIn.refreshToken.trim().length > 0) {
    const val = gdriveIn.refreshToken.trim();
    next.gdrive.refreshTokenEnc = encryptStoredSecret(val);
    rawOverrides.gdriveRefreshToken = val;
  } else if (gdriveIn.clearRefreshToken === true) {
    next.gdrive.refreshTokenEnc = '';
  }

  if (
    typeof gdriveIn.serviceAccountJson === 'string' &&
    gdriveIn.serviceAccountJson.trim().length > 0
  ) {
    const rawJson = gdriveIn.serviceAccountJson.trim();
    let parsedSa: { client_email?: unknown; private_key?: unknown };
    try {
      parsedSa = JSON.parse(rawJson) as { client_email?: unknown; private_key?: unknown };
    } catch {
      throw new Error('JSON da Service Account do Google Drive está malformado.');
    }
    if (
      typeof parsedSa.client_email !== 'string' ||
      !parsedSa.client_email.includes('@') ||
      typeof parsedSa.private_key !== 'string' ||
      !parsedSa.private_key.includes('PRIVATE KEY')
    ) {
      throw new Error(
        'JSON da Service Account inválido: deve conter client_email e private_key válidos.'
      );
    }
    next.gdrive.serviceAccountJsonEnc = encryptStoredSecret(rawJson);
    rawOverrides.gdriveServiceAccountJson = rawJson;
  } else if (gdriveIn.clearServiceAccountJson === true) {
    next.gdrive.serviceAccountJsonEnc = '';
  }

  // OneDrive secrets
  if (typeof onedriveIn.clientSecret === 'string' && onedriveIn.clientSecret.trim().length > 0) {
    const val = onedriveIn.clientSecret.trim();
    next.onedrive.clientSecretEnc = encryptStoredSecret(val);
    rawOverrides.onedriveClientSecret = val;
  } else if (onedriveIn.clearClientSecret === true) {
    next.onedrive.clientSecretEnc = '';
  }

  if (typeof onedriveIn.refreshToken === 'string' && onedriveIn.refreshToken.trim().length > 0) {
    const val = onedriveIn.refreshToken.trim();
    next.onedrive.refreshTokenEnc = encryptStoredSecret(val);
    rawOverrides.onedriveRefreshToken = val;
  } else if (onedriveIn.clearRefreshToken === true) {
    next.onedrive.refreshTokenEnc = '';
  }

  // Dropbox secrets
  if (typeof dropboxIn.appSecret === 'string' && dropboxIn.appSecret.trim().length > 0) {
    const val = dropboxIn.appSecret.trim();
    next.dropbox.appSecretEnc = encryptStoredSecret(val);
    rawOverrides.dropboxAppSecret = val;
  } else if (dropboxIn.clearAppSecret === true) {
    next.dropbox.appSecretEnc = '';
  }

  if (typeof dropboxIn.refreshToken === 'string' && dropboxIn.refreshToken.trim().length > 0) {
    const val = dropboxIn.refreshToken.trim();
    next.dropbox.refreshTokenEnc = encryptStoredSecret(val);
    rawOverrides.dropboxRefreshToken = val;
  } else if (dropboxIn.clearRefreshToken === true) {
    next.dropbox.refreshTokenEnc = '';
  }

  if (typeof dropboxIn.accessToken === 'string' && dropboxIn.accessToken.trim().length > 0) {
    const val = dropboxIn.accessToken.trim();
    next.dropbox.accessTokenEnc = encryptStoredSecret(val);
    rawOverrides.dropboxAccessToken = val;
  } else if (dropboxIn.clearAccessToken === true) {
    next.dropbox.accessTokenEnc = '';
  }

  // MEGA secrets
  if (typeof megaIn.s4SecretAccessKey === 'string' && megaIn.s4SecretAccessKey.length > 0) {
    next.mega.s4SecretAccessKeyEnc = encryptStoredSecret(megaIn.s4SecretAccessKey);
    rawOverrides.megaS4SecretAccessKey = megaIn.s4SecretAccessKey;
  } else if (megaIn.clearS4SecretAccessKey === true) {
    next.mega.s4SecretAccessKeyEnc = '';
  }

  if (typeof megaIn.webdavPassword === 'string' && megaIn.webdavPassword.length > 0) {
    next.mega.webdavPasswordEnc = encryptStoredSecret(megaIn.webdavPassword);
    rawOverrides.megaWebdavPassword = megaIn.webdavPassword;
  } else if (megaIn.clearWebdavPassword === true) {
    next.mega.webdavPasswordEnc = '';
  }

  // Enterprise secrets (S3, WebDAV, HTTP)
  if (typeof s3In.secretAccessKey === 'string' && s3In.secretAccessKey.length > 0) {
    next.s3.secretAccessKeyEnc = encryptStoredSecret(s3In.secretAccessKey);
    rawOverrides.s3SecretAccessKey = s3In.secretAccessKey;
  } else if (s3In.clearSecretAccessKey === true) {
    next.s3.secretAccessKeyEnc = '';
  }

  if (typeof webdavIn.password === 'string' && webdavIn.password.length > 0) {
    next.webdav.passwordEnc = encryptStoredSecret(webdavIn.password);
    rawOverrides.webdavPassword = webdavIn.password;
  } else if (webdavIn.clearPassword === true) {
    next.webdav.passwordEnc = '';
  }

  if (typeof httpIn.bearerToken === 'string' && httpIn.bearerToken.length > 0) {
    next.http.bearerTokenEnc = encryptStoredSecret(httpIn.bearerToken);
    rawOverrides.httpBearerToken = httpIn.bearerToken;
  } else if (httpIn.clearBearerToken === true) {
    next.http.bearerTokenEnc = '';
  }

  // Validate active destination parameters strictly (including SSRF guard for external URLs)
  if (type === 'gdrive') {
    if (next.gdrive.folderId && !GDRIVE_ID_RE.test(next.gdrive.folderId)) {
      throw new Error('ID da pasta do Google Drive inválido.');
    }
    if (next.gdrive.sharedDriveId && !GDRIVE_ID_RE.test(next.gdrive.sharedDriveId)) {
      throw new Error('ID do Drive Compartilhado (Shared Drive) do Google Drive inválido.');
    }
    if (next.gdrive.authMode === 'service_account') {
      if (!next.gdrive.serviceAccountJsonEnc) {
        throw new Error('Cole o JSON da Service Account do Google Drive.');
      }
    } else {
      if (!next.gdrive.clientId) throw new Error('Informe o Client ID do Google Drive.');
      if (!next.gdrive.clientSecretEnc) throw new Error('Informe o Client Secret do Google Drive.');
      if (!next.gdrive.refreshTokenEnc) throw new Error('Informe o Refresh Token do Google Drive.');
    }
  } else if (type === 'onedrive') {
    if (!ONEDRIVE_TENANT_RE.test(next.onedrive.tenantId)) {
      throw new Error('Tenant ID do Microsoft OneDrive / Entra ID inválido.');
    }
    if (!next.onedrive.clientId) {
      throw new Error('Informe o Application (Client) ID do Microsoft OneDrive.');
    }
    if (!next.onedrive.refreshTokenEnc) {
      throw new Error('Informe o Refresh Token do Microsoft OneDrive.');
    }
    if (next.onedrive.driveId && !ONEDRIVE_DRIVE_ID_RE.test(next.onedrive.driveId)) {
      throw new Error('Drive ID (SharePoint / OneDrive for Business) inválido.');
    }
  } else if (type === 'dropbox') {
    const hasRefreshFlow =
      Boolean(next.dropbox.appKey) &&
      Boolean(next.dropbox.appSecretEnc) &&
      Boolean(next.dropbox.refreshTokenEnc);
    const hasAccessToken = Boolean(next.dropbox.accessTokenEnc);
    if (!hasRefreshFlow && !hasAccessToken) {
      throw new Error(
        'Informe App Key + App Secret + Refresh Token (recomendado 24/7) ou um Access Token do Dropbox.'
      );
    }
  } else if (type === 'mega') {
    if (next.mega.mode === 'webdav') {
      await assertSafeExternalUrl(next.mega.webdavUrl);
    } else {
      if (!MEGA_REGION_RE.test(next.mega.s4Region)) {
        throw new Error('Região do MEGA S4 inválida (ex.: eu-central-1, us-east-1).');
      }
      if (!next.mega.s4Bucket) throw new Error('Informe o nome do bucket no MEGA S4.');
      if (!next.mega.s4AccessKeyId) throw new Error('Informe o Access Key ID do MEGA S4.');
      if (!next.mega.s4SecretAccessKeyEnc) {
        throw new Error('Informe a Secret Access Key do MEGA S4.');
      }
      if (next.mega.s4Endpoint) {
        await assertSafeExternalUrl(next.mega.s4Endpoint);
      }
    }
  } else if (type === 's3') {
    if (!next.s3.bucket) throw new Error('Informe o nome do bucket S3.');
    if (!next.s3.accessKeyId) throw new Error('Informe o Access Key ID S3.');
    if (next.s3.endpoint) {
      await assertSafeExternalUrl(next.s3.endpoint);
    }
  } else if (type === 'webdav') {
    await assertSafeExternalUrl(next.webdav.url);
  } else if (type === 'folder') {
    next.folder.path = validateFolderDestinationPath(next.folder.path);
  } else if (type === 'http') {
    await assertSafeExternalUrl(next.http.url);
  }

  return { next, rawOverrides };
}

backupRouter.put('/remote', async (req: AuthedRequest, res) => {
  if (!requireReauth(req, res, 'alterar destino remoto de backup')) return;
  try {
    const current = loadBackupConfig().remote;
    const { next } = await buildMergedRemoteConfig(current, req.body ?? {});

    const updated = updateBackupConfig((draft) => {
      draft.remote = next;
    });

    logEngine.record({
      source: 'panel',
      level: 'audit',
      username: req.user!.username,
      action: 'backup.remote_config_updated',
      message: `Destino remoto de backup atualizado: tipo="${next.type}", retenção=${next.retentionCount}.`,
    });

    res.json({ remote: toPublicRemoteConfig(updated.remote) });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Configuração de destino remoto inválida.',
    });
  }
});

backupRouter.post('/remote/test', async (req: AuthedRequest, res) => {
  if (!enforceBackupRateLimit(req, res, 'remote-test', 20)) return;
  try {
    const current = loadBackupConfig().remote;
    const hasDraft = req.body && typeof req.body === 'object' && Object.keys(req.body).length > 0;
    let target = current;
    let overrides: RemoteSecretOverrides = {};

    if (hasDraft) {
      const merged = await buildMergedRemoteConfig(current, req.body);
      target = merged.next;
      overrides = merged.rawOverrides;
    }

    const message = await testRemoteDestination(target, overrides);
    res.json({ ok: true, message });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Falha ao testar conexão com destino remoto.',
    });
  }
});

backupRouter.post('/remote/push', async (req: AuthedRequest, res) => {
  if (!enforceBackupRateLimit(req, res, 'remote-push', 10)) return;
  try {
    const passwordOverride =
      typeof req.body?.password === 'string' && req.body.password.length > 0
        ? req.body.password
        : undefined;
    const useDefaultPassword = req.body?.useDefaultPassword !== false;
    const includeShareFiles =
      req.body?.includeShareFiles !== undefined ? Boolean(req.body.includeShareFiles) : undefined;

    const result = await runRemotePushBackup({
      triggeredBy: req.user!.username,
      passwordOverride,
      useDefaultPassword,
      includeShareFiles,
    });

    res.json({ ok: true, ...result });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Falha ao enviar backup para o destino remoto.',
    });
  }
});

// --- 4. Automatic Schedule & Local Copies ---

backupRouter.put('/schedule', (req: AuthedRequest, res) => {
  try {
    const current = loadBackupConfig().schedule;
    const enabled = req.body?.enabled !== undefined ? Boolean(req.body.enabled) : current.enabled;
    const frequency = String(req.body?.frequency ?? current.frequency) as BackupScheduleFrequency;
    if (!ALLOWED_FREQUENCIES.has(frequency)) {
      res.status(400).json({ error: 'Frequência de agendamento inválida.' });
      return;
    }

    const timeOfDay = String(req.body?.timeOfDay ?? current.timeOfDay).trim();
    if (!TIME_RE.test(timeOfDay)) {
      res.status(400).json({ error: 'Horário inválido. Utilize o formato HH:MM (ex.: 02:30).' });
      return;
    }

    const rawDays: unknown[] = Array.isArray(req.body?.daysOfWeek)
      ? req.body.daysOfWeek
      : current.daysOfWeek;
    const parsedDays: number[] = rawDays
      .map((val) => Number(val))
      .filter((d) => Number.isInteger(d) && d >= 0 && d <= 6);
    const daysOfWeek: number[] = Array.from(new Set<number>(parsedDays)).sort((a, b) => a - b);
    if (frequency === 'weekly' && daysOfWeek.length === 0) {
      res.status(400).json({ error: 'Selecione pelo menos um dia da semana para o backup semanal.' });
      return;
    }

    const intervalHours = Number(req.body?.intervalHours ?? current.intervalHours);
    if (!Number.isInteger(intervalHours) || intervalHours < 1 || intervalHours > 168) {
      res.status(400).json({ error: 'Intervalo deve ser um número inteiro entre 1 e 168 horas.' });
      return;
    }

    const localRetentionCount = Number(req.body?.localRetentionCount ?? current.localRetentionCount);
    if (!Number.isInteger(localRetentionCount) || localRetentionCount < 1 || localRetentionCount > 100) {
      res.status(400).json({ error: 'Retenção local deve ser um inteiro entre 1 e 100 cópias.' });
      return;
    }

    const includeShareFiles =
      req.body?.includeShareFiles !== undefined
        ? Boolean(req.body.includeShareFiles)
        : current.includeShareFiles;
    const pushToRemote =
      req.body?.pushToRemote !== undefined ? Boolean(req.body.pushToRemote) : current.pushToRemote;

    let defaultPasswordEnc = current.defaultPasswordEnc;
    if (req.body?.clearDefaultPassword === true) {
      defaultPasswordEnc = '';
    } else if (typeof req.body?.defaultPassword === 'string' && req.body.defaultPassword.length > 0) {
      if (req.body.defaultPassword.length < 4) {
        res.status(400).json({
          error: 'A senha padrão de criptografia deve ter pelo menos 4 caracteres.',
        });
        return;
      }
      defaultPasswordEnc = encryptStoredSecret(req.body.defaultPassword);
    }

    const updated = updateBackupConfig((draft) => {
      draft.schedule = {
        ...draft.schedule,
        enabled,
        frequency,
        timeOfDay,
        daysOfWeek,
        intervalHours,
        localRetentionCount,
        includeShareFiles,
        pushToRemote,
        defaultPasswordEnc,
        updatedAt: new Date().toISOString(),
      };
    });

    logEngine.record({
      source: 'panel',
      level: 'audit',
      username: req.user!.username,
      action: 'backup.schedule_updated',
      message: `Agendamento de backup atualizado: ${enabled ? `ativo (${frequency})` : 'desativado'}, retenção local=${localRetentionCount}.`,
    });

    res.json({ schedule: toPublicScheduleConfig(updated.schedule) });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Erro ao salvar agendamento de backup.',
    });
  }
});

backupRouter.post('/local/run', async (req: AuthedRequest, res) => {
  try {
    const cfg = loadBackupConfig();
    const useDefaultPassword = req.body?.useDefaultPassword !== false;
    const manualPassword = typeof req.body?.password === 'string' ? req.body.password : '';
    const encryptRequested =
      req.body?.encrypt !== undefined
        ? Boolean(req.body.encrypt)
        : Boolean(manualPassword || getDefaultBackupPassword());

    let password = '';
    if (encryptRequested) {
      password = manualPassword || (useDefaultPassword ? getDefaultBackupPassword() : '');
      if (password.length < 4) {
        res.status(400).json({
          error:
            'Informe uma senha com pelo menos 4 caracteres ou configure uma senha padrão de criptografia.',
        });
        return;
      }
    }

    const includeShareFiles =
      req.body?.includeShareFiles !== undefined
        ? Boolean(req.body.includeShareFiles)
        : cfg.schedule.includeShareFiles;

    const { record } = await createLocalBackupFile({
      source: 'manual',
      encrypt: encryptRequested,
      password: password || undefined,
      includeShareFiles,
      triggeredBy: req.user!.username,
      retentionCount: cfg.schedule.localRetentionCount,
      recordHistory: true,
    });

    logEngine.record({
      source: 'panel',
      level: 'audit',
      username: req.user!.username,
      action: 'backup.local_created',
      message: `Cópia local de backup criada: "${record.filename}" (${record.sizeBytes} bytes).`,
    });

    res.status(201).json({
      record,
      localBackups: listLocalBackups(),
    });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Falha ao gerar cópia local de backup.',
    });
  }
});

backupRouter.post('/local/:id/restore', async (req: AuthedRequest, res) => {
  if (!requireReauth(req, res, 'restaurar cópia local de backup')) return;
  try {
    const localBackupId = String(req.params.id || '');
    const password = typeof req.body?.password === 'string' ? req.body.password : undefined;
    const preserveCurrentUsers = req.body?.preserveCurrentUsers !== false;

    const result = await commitRestore({
      localBackupId,
      password,
      preserveCurrentUsers,
      currentUser: req.user!,
      currentSessionTokenId: req.sessionTokenId,
    });

    res.json(result);
  } catch (err) {
    const status = err instanceof BackupDecryptionError ? 422 : 400;
    res.status(status).json({
      error: err instanceof Error ? err.message : 'Falha ao restaurar cópia local.',
      code: err instanceof BackupDecryptionError ? err.code : undefined,
    });
  }
});

backupRouter.delete('/local/:id', (req: AuthedRequest, res) => {
  try {
    const id = String(req.params.id || '');
    const deleted = deleteLocalBackup(id);
    if (!deleted) {
      res.status(404).json({ error: 'Cópia local não encontrada.' });
      return;
    }

    logEngine.record({
      source: 'panel',
      level: 'audit',
      username: req.user!.username,
      action: 'backup.local_deleted',
      message: `Cópia local "${id}" excluída do servidor.`,
    });

    res.json({ ok: true, localBackups: listLocalBackups() });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Não foi possível excluir a cópia local.',
    });
  }
});
