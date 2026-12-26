import { useEffect, useRef, useState } from 'react';
import type { LogEntry, SessionTerminationCode } from '../../shared/types';

export interface SessionTerminationNotice {
  code: SessionTerminationCode;
  message: string;
}

type SessionTerminationListener = (notice: SessionTerminationNotice) => void;
const terminationListeners = new Set<SessionTerminationListener>();

const SESSION_TERMINATION_CODES = new Set<string>([
  'SESSION_IDLE_EXPIRED',
  'SESSION_LIMIT_EXCEEDED',
  'SESSION_EXPIRED',
  'SESSION_REVOKED',
]);

export function subscribeSessionTermination(listener: SessionTerminationListener): () => void {
  terminationListeners.add(listener);
  return () => {
    terminationListeners.delete(listener);
  };
}

function emitSessionTerminationIfNeeded(
  status: number,
  hadToken: boolean,
  code?: string,
  message?: string
): void {
  if (status !== 401 || !hadToken) return;
  const resolvedCode: SessionTerminationCode =
    code && SESSION_TERMINATION_CODES.has(code)
      ? (code as SessionTerminationCode)
      : 'SESSION_REVOKED';
  const resolvedMessage =
    message || 'Sua sessão foi encerrada. Faça login novamente para continuar.';
  for (const listener of terminationListeners) {
    try {
      listener({ code: resolvedCode, message: resolvedMessage });
    } catch {
      // Ignore listener error
    }
  }
}

export class ApiError extends Error {
  public readonly status: number;
  public readonly code?: string;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function buildReauthPayload(
  secret: string,
  twoFactorEnabled?: boolean
): { reauthPassword?: string; reauthTotpCode?: string } {
  const digits = secret.trim().replace(/[\s-]+/g, '');
  if (twoFactorEnabled && /^\d{6}$/.test(digits)) {
    return { reauthTotpCode: digits };
  }
  return { reauthPassword: secret };
}

export async function apiRequest<T>(
  path: string,
  options: {
    method?: string;
    token?: string | null;
    body?: unknown;
    backgroundSync?: boolean;
  } = {}
): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  if (options.backgroundSync) {
    headers['X-Background-Sync'] = '1';
  }
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(path, {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  if (!res.ok) {
    let message = `Erro HTTP ${res.status}`;
    let code: string | undefined;
    try {
      const data = (await res.json()) as { error?: string; code?: string };
      if (data?.error) message = data.error;
      if (typeof data?.code === 'string') code = data.code;
    } catch {
      // Non-JSON error body
    }
    emitSessionTerminationIfNeeded(res.status, Boolean(options.token), code, message);
    throw new ApiError(message, res.status, code);
  }

  return (await res.json()) as T;
}

export async function apiDownloadText(
  path: string,
  token: string,
  filename: string
): Promise<void> {
  const res = await fetch(path, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) {
    throw new ApiError(`Falha ao exportar arquivo (HTTP ${res.status})`, res.status);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

export async function apiFetchBlob(
  path: string,
  token: string,
  signal?: AbortSignal
): Promise<{ blob: Blob; contentType: string }> {
  const res = await fetch(path, {
    headers: { Authorization: `Bearer ${token}` },
    signal,
  });
  if (!res.ok) {
    let message = `Não foi possível abrir o arquivo (HTTP ${res.status})`;
    let code: string | undefined;
    try {
      const data = (await res.json()) as { error?: string; code?: string };
      if (data?.error) message = data.error;
      if (typeof data?.code === 'string') code = data.code;
    } catch {
      // Non-JSON error body
    }
    emitSessionTerminationIfNeeded(res.status, Boolean(token), code, message);
    throw new ApiError(message, res.status, code);
  }
  const blob = await res.blob();
  const contentType = res.headers.get('content-type') || blob.type || 'application/octet-stream';
  return { blob, contentType };
}

export function apiUploadFile<T>(
  url: string,
  token: string,
  file: File,
  onProgress?: (percent: number) => void
): Promise<T> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', url, true);
    xhr.setRequestHeader('Authorization', `Bearer ${token}`);
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.setRequestHeader('X-File-Name', encodeURIComponent(file.name));

    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable && onProgress) {
        onProgress(Math.round((ev.loaded / ev.total) * 100));
      }
    };

    xhr.onload = () => {
      let parsed: unknown = null;
      try {
        parsed = JSON.parse(xhr.responseText);
      } catch {
        // Non-JSON response
      }

      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(parsed as T);
      } else {
        const msg =
          parsed && typeof parsed === 'object' && 'error' in parsed && typeof (parsed as { error?: unknown }).error === 'string'
            ? (parsed as { error: string }).error
            : `Falha no envio do arquivo (HTTP ${xhr.status})`;
        reject(new ApiError(msg, xhr.status));
      }
    };

    xhr.onerror = () => {
      reject(new ApiError('Erro de conexão ao enviar arquivo.', 0));
    };

    xhr.send(file);
  });
}

export type StreamStatus = 'connecting' | 'connected' | 'reconnecting' | 'denied';

export function useLiveLogStream(token: string | null, enabled: boolean) {
  const [entries, setEntries] = useState<LogEntry[]>([]);
  const [status, setStatus] = useState<StreamStatus>('connecting');
  const [paused, setPaused] = useState(false);
  const pausedRef = useRef(paused);
  pausedRef.current = paused;
  const bufferedRef = useRef<LogEntry[]>([]);

  useEffect(() => {
    if (!token || !enabled) return;

    let closed = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let heartbeatTimer: number | null = null;

    const connect = () => {
      if (closed) return;
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsUrl = `${protocol}//${window.location.host}/ws/logs`;
      ws = new WebSocket(wsUrl);

      ws.onopen = () => {
        ws?.send(JSON.stringify({ type: 'auth', token }));
        heartbeatTimer = window.setInterval(() => {
          if (ws?.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'ping' }));
          }
        }, 25_000);
      };

      ws.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data) as {
            type: string;
            entries?: LogEntry[];
            entry?: LogEntry;
          };

          if (payload.type === 'init' && Array.isArray(payload.entries)) {
            setStatus('connected');
            setEntries(payload.entries);
          } else if (payload.type === 'log' && payload.entry) {
            const incoming = payload.entry;
            if (pausedRef.current) {
              bufferedRef.current = [...bufferedRef.current, incoming].slice(-200);
              return;
            }
            setEntries((prev) => {
              if (prev.some((e) => e.id === incoming.id)) return prev;
              const next = [...prev, incoming];
              return next.length > 500 ? next.slice(-500) : next;
            });
          } else if (payload.type === 'error') {
            setStatus('denied');
          }
        } catch {
          // Ignore invalid JSON frames
        }
      };

      ws.onclose = (ev) => {
        if (heartbeatTimer) window.clearInterval(heartbeatTimer);
        if (closed) return;
        if (ev.code === 4001 || ev.code === 4003) {
          setStatus('denied');
          return;
        }
        setStatus('reconnecting');
        reconnectTimer = window.setTimeout(connect, 2500);
      };

      ws.onerror = () => {
        ws?.close();
      };
    };

    connect();

    return () => {
      closed = true;
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      if (heartbeatTimer) window.clearInterval(heartbeatTimer);
      ws?.close();
    };
  }, [token, enabled]);

  const togglePause = () => {
    setPaused((prev) => {
      const next = !prev;
      if (!next && bufferedRef.current.length > 0) {
        const flush = bufferedRef.current;
        bufferedRef.current = [];
        setEntries((curr) => {
          const existingIds = new Set(curr.map((e) => e.id));
          const unique = flush.filter((e) => !existingIds.has(e.id));
          return [...curr, ...unique].slice(-500);
        });
      }
      return next;
    });
  };

  const clearView = () => setEntries([]);

  return { entries, status, paused, togglePause, clearView };
}
