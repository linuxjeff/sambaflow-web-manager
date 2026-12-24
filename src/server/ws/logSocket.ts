import type http from 'node:http';
import type https from 'node:https';
import { WebSocket, WebSocketServer } from 'ws';
import type { LogEntry } from '../../shared/types.ts';
import {
  authenticateTokenDetailed,
  sessionEvents,
  type SessionPolicyUpdatedEvent,
  type SessionTerminatedEvent,
} from '../auth/session.ts';
import { logEngine } from '../samba/logWatcher.ts';

interface ClientMeta {
  channel: 'logs' | 'session';
  authenticated: boolean;
  username?: string;
  userId?: string;
  token?: string;
  tokenId?: string;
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
    if (pathname !== '/ws/logs' && pathname !== '/ws/session') return;
    if (!isAllowedWsOrigin(request)) {
      socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
    const channel: 'logs' | 'session' = pathname === '/ws/logs' ? 'logs' : 'session';
    wss.handleUpgrade(request, socket, head, (ws) => {
      wss.emit('connection', ws, request, channel);
    });
  };

  server.on('upgrade', onUpgrade);

  const checkClientSession = (meta: ClientMeta) => {
    if (!meta.authenticated || !meta.token) {
      return { ok: false as const, code: 'SESSION_REVOKED', message: 'Sessão não autenticada.' };
    }
    // Never renew lastActivityAt from WebSocket heartbeats or log fanout
    const auth = authenticateTokenDetailed(meta.token, { touchActivity: false });
    if (!auth.ok) {
      return { ok: false as const, code: auth.code, message: auth.error };
    }
    if (meta.channel === 'logs') {
      if (auth.user.passwordChangeRequired || !auth.user.effectivePermissions.includes('logs:read')) {
        return { ok: false as const, code: 'FORBIDDEN', message: 'Permissão logs:read revogada.' };
      }
    }
    return { ok: true as const, user: auth.user };
  };

  const disconnectWithNotice = (ws: WebSocket, code: string, message: string) => {
    try {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'session_terminated', code, message }));
      }
    } catch {
      // Ignore write error on closing socket
    }
    try {
      ws.close(4001, code);
    } catch {
      // Ignore close error
    }
    clients.delete(ws);
  };

  const onSessionTerminated = (evt: SessionTerminatedEvent) => {
    for (const [ws, meta] of Array.from(clients.entries())) {
      if (!meta.authenticated || meta.tokenId !== evt.tokenId) continue;
      disconnectWithNotice(ws, evt.code, evt.message);
    }
  };

  const onSessionPolicyUpdated = (evt: SessionPolicyUpdatedEvent) => {
    const payload = JSON.stringify({
      type: 'session_policy_updated',
      scope: evt.scope,
      userId: evt.userId ?? null,
    });
    for (const [ws, meta] of clients.entries()) {
      if (!meta.authenticated || ws.readyState !== WebSocket.OPEN) continue;
      if (evt.scope === 'global' || (evt.userId && meta.userId === evt.userId)) {
        try {
          ws.send(payload);
        } catch {
          // Ignore send errors
        }
      }
    }
  };

  const onLog = (entry: LogEntry) => {
    const payload = JSON.stringify({ type: 'log', entry });
    for (const [ws, meta] of Array.from(clients.entries())) {
      if (meta.channel !== 'logs' || !meta.authenticated || ws.readyState !== WebSocket.OPEN) {
        continue;
      }
      const check = checkClientSession(meta);
      if (!check.ok) {
        disconnectWithNotice(ws, check.code, check.message);
        continue;
      }
      ws.send(payload);
    }
  };

  logEngine.on('log', onLog);
  sessionEvents.on('terminated', onSessionTerminated);
  sessionEvents.on('policy-updated', onSessionPolicyUpdated);

  wss.on('connection', (ws: WebSocket, _req: http.IncomingMessage, channel: 'logs' | 'session' = 'logs') => {
    clients.set(ws, { channel, authenticated: false });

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
          if (meta?.authenticated) {
            const check = checkClientSession(meta);
            if (!check.ok) {
              disconnectWithNotice(ws, check.code, check.message);
              return;
            }
          }
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'pong' }));
          }
          return;
        }

        if (msg.type === 'auth') {
          const meta = clients.get(ws);
          const targetChannel = meta?.channel ?? channel;
          const auth = authenticateTokenDetailed(msg.token, { touchActivity: false });
          if (!auth.ok) {
            disconnectWithNotice(ws, auth.code, auth.error);
            return;
          }

          if (
            targetChannel === 'logs' &&
            (auth.user.passwordChangeRequired || !auth.user.effectivePermissions.includes('logs:read'))
          ) {
            ws.send(
              JSON.stringify({
                type: 'error',
                message: auth.user.passwordChangeRequired
                  ? 'Troca obrigatória de senha pendente antes de acessar os logs.'
                  : 'Acesso negado ao stream de logs (permissão logs:read necessária).',
              })
            );
            ws.close(4003, 'Forbidden');
            return;
          }

          clearTimeout(authTimeout);
          clients.set(ws, {
            channel: targetChannel,
            authenticated: true,
            username: auth.user.username,
            userId: auth.user.id,
            token: msg.token,
            tokenId: auth.tokenId,
          });

          if (targetChannel === 'logs') {
            ws.send(
              JSON.stringify({
                type: 'init',
                entries: logEngine.getRecent({ limit: 150 }),
              })
            );
          } else {
            ws.send(
              JSON.stringify({
                type: 'session_ready',
                effectiveSessionPolicy: auth.user.effectiveSessionPolicy,
              })
            );
          }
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
    sessionEvents.off('terminated', onSessionTerminated);
    sessionEvents.off('policy-updated', onSessionPolicyUpdated);
  });

  return wss;
}
