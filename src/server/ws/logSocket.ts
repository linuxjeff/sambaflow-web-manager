import type http from 'node:http';
import type https from 'node:https';
import { WebSocket, WebSocketServer } from 'ws';
import type { LogEntry } from '../../shared/types.ts';
import { authenticateToken } from '../auth/session.ts';
import { logEngine } from '../samba/logWatcher.ts';

interface ClientMeta {
  authenticated: boolean;
  username?: string;
  token?: string;
}

export function attachLogWebSocket(server: http.Server | https.Server): WebSocketServer {
  const wss = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 });
  const clients = new Map<WebSocket, ClientMeta>();

  const isAllowedWsOrigin = (request: http.IncomingMessage): boolean => {
    const originHeader = request.headers.origin;
    if (!originHeader) return true; // Non-browser clients (e.g. CLI/tests)
    try {
      const originHost = new URL(originHeader).host.toLowerCase();
      const forwardedHost = String(request.headers['x-forwarded-host'] || '')
        .split(',')[0]
        .trim()
        .toLowerCase();
      const directHost = String(request.headers.host || '').trim().toLowerCase();
      return Boolean(
        (forwardedHost && originHost === forwardedHost) ||
          (directHost && originHost === directHost)
      );
    } catch {
      return false;
    }
  };

  const onUpgrade = (
    request: http.IncomingMessage,
    socket: import('node:stream').Duplex,
    head: Buffer
  ) => {
    const pathname = new URL(request.url || '/', 'http://localhost').pathname;
    if (pathname !== '/ws/logs') return;
    if (!isAllowedWsOrigin(request)) {
      socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
    wss.handleUpgrade(request, socket, head, (ws) => {
      wss.emit('connection', ws, request);
    });
  };

  server.on('upgrade', onUpgrade);

  const isClientStillAuthorized = (meta: ClientMeta): boolean => {
    if (!meta.authenticated || !meta.token) return false;
    const user = authenticateToken(meta.token);
    return Boolean(
      user && !user.passwordChangeRequired && user.effectivePermissions.includes('logs:read')
    );
  };

  const onLog = (entry: LogEntry) => {
    const payload = JSON.stringify({ type: 'log', entry });
    for (const [ws, meta] of clients.entries()) {
      if (!meta.authenticated || ws.readyState !== WebSocket.OPEN) continue;
      if (!isClientStillAuthorized(meta)) {
        ws.close(4001, 'Session expired or revoked');
        clients.delete(ws);
        continue;
      }
      ws.send(payload);
    }
  };

  logEngine.on('log', onLog);

  wss.on('connection', (ws) => {
    clients.set(ws, { authenticated: false });

    // Require client authentication within 5 seconds
    const authTimeout = setTimeout(() => {
      const meta = clients.get(ws);
      if (!meta?.authenticated) {
        ws.close(4001, 'Authentication timeout');
      }
    }, 5000);

    ws.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw.toString('utf-8')) as {
          type?: string;
          token?: string;
        };

        if (msg.type === 'ping') {
          const meta = clients.get(ws);
          if (meta?.authenticated && !isClientStillAuthorized(meta)) {
            ws.close(4001, 'Session expired or revoked');
            clients.delete(ws);
            return;
          }
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'pong' }));
          }
          return;
        }

        if (msg.type === 'auth') {
          const user = authenticateToken(msg.token);
          if (
            !user ||
            user.passwordChangeRequired ||
            !user.effectivePermissions.includes('logs:read')
          ) {
            ws.send(
              JSON.stringify({
                type: 'error',
                message: user?.passwordChangeRequired
                  ? 'Troca obrigatória de senha pendente antes de acessar os logs.'
                  : 'Acesso negado ao stream de logs (permissão logs:read necessária).',
              })
            );
            ws.close(4003, 'Forbidden');
            return;
          }

          clearTimeout(authTimeout);
          clients.set(ws, { authenticated: true, username: user.username, token: msg.token });

          ws.send(
            JSON.stringify({
              type: 'init',
              entries: logEngine.getRecent({ limit: 150 }),
            })
          );
        }
      } catch {
        // Ignore malformed client frames
      }
    });

    ws.on('close', () => {
      clearTimeout(authTimeout);
      clients.delete(ws);
    });

    ws.on('error', () => {
      clearTimeout(authTimeout);
      clients.delete(ws);
    });
  });

  wss.on('close', () => {
    server.off('upgrade', onUpgrade);
    logEngine.off('log', onLog);
  });

  return wss;
}
