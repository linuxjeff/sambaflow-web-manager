import 'dotenv/config';
import http from 'node:http';
import path from 'node:path';
import express from 'express';
import { serverConfig } from './src/server/config.ts';
import { authRouter } from './src/server/routes/authRoutes.ts';
import { directoriesRouter } from './src/server/routes/directoriesRoutes.ts';
import { logsAndSystemRouter } from './src/server/routes/logsAndSystemRoutes.ts';
import { rbacRouter } from './src/server/routes/rbacRoutes.ts';
import { sambaUsersRouter } from './src/server/routes/sambaUsersRoutes.ts';
import { sharesRouter } from './src/server/routes/sharesRoutes.ts';
import { initializeSmbConfOnBoot } from './src/server/samba/systemAdapter.ts';
import { attachLogWebSocket } from './src/server/ws/logSocket.ts';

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
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir, { index: false }));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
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
