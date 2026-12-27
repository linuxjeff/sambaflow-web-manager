import 'dotenv/config';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { serverConfig } from './src/server/config.ts';
import { startSessionSweepScheduler, stopSessionSweepScheduler } from './src/server/auth/session.ts';
import { stateStore } from './src/server/db/store.ts';
import { authRouter } from './src/server/routes/authRoutes.ts';
import { backupRouter } from './src/server/routes/backupRoutes.ts';
import { directoriesRouter } from './src/server/routes/directoriesRoutes.ts';
import { filesRouter } from './src/server/routes/filesRoutes.ts';
import { logsAndSystemRouter } from './src/server/routes/logsAndSystemRoutes.ts';
import { rbacRouter } from './src/server/routes/rbacRoutes.ts';
import { sambaUsersRouter } from './src/server/routes/sambaUsersRoutes.ts';
import { sharesRouter } from './src/server/routes/sharesRoutes.ts';
import { startBackupScheduler, stopBackupScheduler } from './src/server/backup/backupScheduler.ts';
import { startShareExpirationScheduler } from './src/server/samba/delegationManager.ts';
import { logEngine } from './src/server/samba/logWatcher.ts';
import { initializeSmbConfOnBoot } from './src/server/samba/systemAdapter.ts';
import {
  DEFAULT_MDNS_HOSTNAME,
  mdnsService,
  normalizeAndValidateMdnsHostname,
} from './src/server/network/mdnsService.ts';
import {
  getRuntimeListenerState,
  loadTlsCredentials,
  setRuntimeListenerState,
} from './src/server/tls/tlsManager.ts';
import { attachLogWebSocket } from './src/server/ws/logSocket.ts';

function resolveStaticDistDir(): string {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  if (fs.existsSync(path.join(currentDir, 'index.html'))) {
    return currentDir;
  }
  const cwdDist = path.resolve(process.cwd(), 'dist');
  if (fs.existsSync(path.join(cwdDist, 'index.html'))) {
    return cwdDist;
  }
  return cwdDist;
}

async function bootstrap(): Promise<void> {
  initializeSmbConfOnBoot();
  startShareExpirationScheduler();
  startSessionSweepScheduler();
  startBackupScheduler();

  const isProd = process.env.NODE_ENV === 'production';
  const state = stateStore.get();
  if (state.systemSettings.logRetention?.retentionDays) {
    logEngine.configureRetention(state.systemSettings.logRetention.retentionDays);
  }
  const wantHttps =
    isProd &&
    (serverConfig.tlsEnabledEnv !== null
      ? serverConfig.tlsEnabledEnv
      : Boolean(state.systemSettings.tls?.enabled));

  let tlsCredentials: ReturnType<typeof loadTlsCredentials> = null;
  if (wantHttps) {
    tlsCredentials = loadTlsCredentials();
    if (!tlsCredentials) {
      console.warn(
        '[SambaGuard] HTTPS solicitado, mas certificado/chave válidos não foram encontrados. Iniciando em HTTP como fallback seguro.'
      );
    }
  }

  const useHttps = Boolean(isProd && tlsCredentials);
  const activeProtocol: 'http' | 'https' = useHttps ? 'https' : 'http';
  const listenPort = useHttps
    ? process.env.HTTPS_PORT
      ? Number(process.env.HTTPS_PORT)
      : state.systemSettings.httpsPort || serverConfig.httpsPort || 443
    : isProd
      ? process.env.PORT
        ? Number(process.env.PORT)
        : state.systemSettings.webPort || serverConfig.port || 80
      : serverConfig.port;

  setRuntimeListenerState(activeProtocol, listenPort);

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', serverConfig.trustProxy ? 1 : false);
  app.use(express.json({ limit: '1mb' }));

  const prodCsp = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob:",
    "media-src 'self' blob:",
    "connect-src 'self' ws: wss:",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'self'",
  ].join('; ');

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (isProd) {
      res.setHeader('Content-Security-Policy', prodCsp);
      res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    }
    if (useHttps) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    next();
  });

  app.use('/api', (_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // Healthcheck for systemd / Debian postinst verification
  app.get('/api/health', (_req, res) => {
    const runtime = getRuntimeListenerState();
    res.json({
      status: 'ok',
      service: 'sambaguard-web',
      mode: serverConfig.mode,
      protocol: runtime.protocol,
      port: runtime.port,
      timestamp: new Date().toISOString(),
    });
  });

  // Modular API routes
  app.use('/api/auth', authRouter);
  app.use('/api/backup', backupRouter);
  app.use('/api/rbac', rbacRouter);
  app.use('/api/shares', sharesRouter);
  app.use('/api/directories', directoriesRouter);
  app.use('/api/files', filesRouter);
  app.use('/api/samba', sambaUsersRouter);
  app.use('/api', logsAndSystemRouter);

  // Return JSON 404 for unknown API paths
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'Endpoint de API não encontrado.' });
  });

  // When HTTPS is active in production, bind ONLY HTTPS (HTTP is completely disabled)
  const server: http.Server | https.Server = useHttps && tlsCredentials
    ? https.createServer(
        {
          key: tlsCredentials.key,
          cert: tlsCredentials.cert,
          ca: tlsCredentials.ca,
          minVersion: 'TLSv1.2',
        },
        app
      )
    : http.createServer(app);

  const logWss = attachLogWebSocket(server);

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const hmrDisabled = process.env.DISABLE_HMR === 'true';
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: hmrDisabled ? false : true,
        ws: { server: server as http.Server },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = resolveStaticDistDir();
    const indexHtmlPath = path.join(distDir, 'index.html');

    // Never expose the bundled backend file via static middleware
    app.use((req, res, next) => {
      if (req.path === '/server.mjs' || req.path.endsWith('/server.mjs')) {
        res.status(404).end();
        return;
      }
      next();
    });

    app.use(
      express.static(distDir, {
        index: false,
        setHeaders: (res, filePath) => {
          if (filePath.includes(`${path.sep}assets${path.sep}`)) {
            res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
          } else {
            res.setHeader('Cache-Control', 'no-cache');
          }
        },
      })
    );

    // Express 4 & 5 compatible SPA fallback for GET/HEAD navigation routes
    app.use((req, res, next) => {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        next();
        return;
      }
      if (!fs.existsSync(indexHtmlPath)) {
        res.status(500).send('Frontend build (dist/index.html) não encontrado.');
        return;
      }
      res.setHeader('Cache-Control', 'no-cache');
      res.sendFile(indexHtmlPath);
    });
  }

  const envMdns = serverConfig.mdnsHostnameEnv
    ? normalizeAndValidateMdnsHostname(serverConfig.mdnsHostnameEnv)
    : null;
  const stateMdns = normalizeAndValidateMdnsHostname(
    state.systemSettings.mdnsName || DEFAULT_MDNS_HOSTNAME
  );
  const initialMdnsHostname = envMdns?.valid
    ? envMdns.hostname
    : stateMdns.valid
      ? stateMdns.hostname
      : DEFAULT_MDNS_HOSTNAME;

  server.listen(listenPort, serverConfig.bindHost, () => {
    console.log(
      `[SambaGuard] Escutando em ${activeProtocol}://${serverConfig.bindHost}:${listenPort} (modo: ${serverConfig.mode}${useHttps ? ', HTTP desativado' : ''})`
    );
    void mdnsService
      .start({
        hostname: initialMdnsHostname,
        protocol: activeProtocol,
        port: listenPort,
      })
      .then((status) => {
        console.log(
          `[SambaGuard] mDNS (${status.mode}): ${status.url}${status.ip ? ` → ${status.ip}` : ''}`
        );
      })
      .catch((err) => {
        console.warn('[SambaGuard] Aviso ao inicializar mDNS (seguindo em standby):', err);
      });
  });

  let shuttingDown = false;
  const handleShutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[SambaGuard] Recebido ${signal}. Encerrando mDNS e servidor web...`);
    try {
      await mdnsService.stop();
    } catch {
      // Best-effort cleanup
    }
    try {
      for (const client of logWss.clients) {
        try {
          client.terminate();
        } catch {
          // Ignore already closed client sockets
        }
      }
      logWss.close();
    } catch {
      // Best-effort WebSocket cleanup
    }
    try {
      stopSessionSweepScheduler();
    } catch {
      // Best-effort session persistence cleanup
    }
    try {
      stopBackupScheduler();
    } catch {
      // Best-effort backup scheduler cleanup
    }
    try {
      logEngine.shutdown();
    } catch {
      // Best-effort watcher cleanup
    }
    server.close(() => {
      process.exit(0);
    });
    if (typeof server.closeAllConnections === 'function') {
      server.closeAllConnections();
    }
    const forceExitTimer = setTimeout(() => process.exit(0), 5_000);
    if (typeof forceExitTimer.unref === 'function') {
      forceExitTimer.unref();
    }
  };

  process.once('SIGINT', () => {
    void handleShutdown('SIGINT');
  });
  process.once('SIGTERM', () => {
    void handleShutdown('SIGTERM');
  });
}

bootstrap().catch((err) => {
  console.error('[SambaGuard] Falha crítica ao iniciar servidor:', err);
  process.exit(1);
});
