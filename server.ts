import 'dotenv/config';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { serverConfig } from './src/server/config.ts';
import { authRouter } from './src/server/routes/authRoutes.ts';
import { directoriesRouter } from './src/server/routes/directoriesRoutes.ts';
import { filesRouter } from './src/server/routes/filesRoutes.ts';
import { logsAndSystemRouter } from './src/server/routes/logsAndSystemRoutes.ts';
import { rbacRouter } from './src/server/routes/rbacRoutes.ts';
import { sambaUsersRouter } from './src/server/routes/sambaUsersRoutes.ts';
import { sharesRouter } from './src/server/routes/sharesRoutes.ts';
import { initializeSmbConfOnBoot } from './src/server/samba/systemAdapter.ts';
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

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '1mb' }));

  // Healthcheck for systemd / Debian postinst verification
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'sambaguard-web',
      mode: serverConfig.mode,
      timestamp: new Date().toISOString(),
    });
  });

  // Modular API routes
  app.use('/api/auth', authRouter);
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

  const server = http.createServer(app);
  attachLogWebSocket(server);

  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const hmrDisabled = process.env.DISABLE_HMR === 'true';
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: hmrDisabled ? false : true,
        ws: { server },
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

    app.use(express.static(distDir));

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
      res.sendFile(indexHtmlPath);
    });
  }

  server.listen(serverConfig.port, '0.0.0.0', () => {
    console.log(
      `[SambaGuard] Escutando em http://0.0.0.0:${serverConfig.port} (modo: ${serverConfig.mode})`
    );
  });
}

bootstrap().catch((err) => {
  console.error('[SambaGuard] Falha crítica ao iniciar servidor:', err);
  process.exit(1);
});
