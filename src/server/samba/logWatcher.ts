import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import type { LogEntry, LogLevel, LogSource } from '../../shared/types.ts';
import { serverConfig } from '../config.ts';

const MAX_BUFFER = 500;
const MAX_AUDIT_FILE_BYTES = 2 * 1024 * 1024; // 2 MiB automatic compaction cap
const ROTATION_CHECK_INTERVAL = 50;

class SambaLogEngine extends EventEmitter {
  private entries: LogEntry[] = [];
  private auditFilePath: string;
  private fileOffsets = new Map<string, number>();
  private watchers: fs.FSWatcher[] = [];
  private writesSinceRotationCheck = 0;

  constructor() {
    super();
    fs.mkdirSync(serverConfig.logDirPath, { recursive: true, mode: 0o750 });
    this.auditFilePath = path.join(serverConfig.logDirPath, 'sambaguard-events.jsonl');
    this.hydrateFromDisk();
    this.watchLinuxLogFiles();
  }

  private hydrateFromDisk(): void {
    if (fs.existsSync(this.auditFilePath)) {
      try {
        const lines = fs
          .readFileSync(this.auditFilePath, 'utf-8')
          .split('\n')
          .filter(Boolean)
          .slice(-MAX_BUFFER);

        for (const line of lines) {
          try {
            const parsed = JSON.parse(line) as LogEntry;
            if (parsed && parsed.id && parsed.timestamp && parsed.message) {
              this.entries.push(parsed);
            }
          } catch {
            // Skip malformed line
          }
        }
        this.compactAuditFileIfNeeded();
      } catch {
        // Ignore read error on first start
      }
    }

    if (this.entries.length === 0) {
      this.record({
        source: 'systemd',
        level: 'info',
        action: 'service.boot',
        message: `SambaGuard inicializado em modo ${serverConfig.mode === 'system' ? 'Linux nativo (systemd/smbd)' : 'staging local'} monitorando ${serverConfig.smbConfPath}.`,
      });
      this.record({
        source: 'smbd',
        level: 'info',
        action: 'smbd.ready',
        message: 'Daemon SMB3 pronto — protocolo mínimo SMB2_10, máximo SMB3_11, auditoria VFS full_audit ativa.',
      });
      this.record({
        source: 'nmbd',
        level: 'info',
        action: 'nmbd.ready',
        message: 'Resolução de nomes NetBIOS ativa para o grupo de trabalho WORKGROUP.',
      });
    }
  }

  private watchLinuxLogFiles(): void {
    const candidates = ['log.smbd', 'log.nmbd'].map((f) =>
      path.join(serverConfig.logDirPath, f)
    );

    for (const filePath of candidates) {
      if (!fs.existsSync(filePath)) continue;
      try {
        const stat = fs.statSync(filePath);
        this.fileOffsets.set(filePath, stat.size);

        const watcher = fs.watch(filePath, (eventType) => {
          if (eventType !== 'change') return;
          this.tailExternalFile(filePath);
        });
        this.watchers.push(watcher);
      } catch {
        // File might not be watchable in restricted containers
      }
    }
  }

  private tailExternalFile(filePath: string): void {
    try {
      const stat = fs.statSync(filePath);
      const prevOffset = this.fileOffsets.get(filePath) ?? 0;
      const start = stat.size < prevOffset ? 0 : prevOffset;
      if (stat.size <= start) return;

      const length = Math.min(stat.size - start, 64 * 1024);
      const fd = fs.openSync(filePath, 'r');
      const buffer = Buffer.alloc(length);
      fs.readSync(fd, buffer, 0, length, start);
      fs.closeSync(fd);

      this.fileOffsets.set(filePath, start + length);

      const source: LogSource = filePath.endsWith('log.nmbd') ? 'nmbd' : 'smbd';
      const lines = buffer.toString('utf-8').split('\n').filter((l) => l.trim().length > 0);
      for (const rawLine of lines) {
        const lower = rawLine.toLowerCase();
        const level: LogLevel = lower.includes('error') || lower.includes('denied')
          ? 'error'
          : lower.includes('warn') || lower.includes('failed')
            ? 'warn'
            : 'info';

        this.record({
          source,
          level,
          action: `${source}.syslog`,
          message: rawLine.trim(),
        });
      }
    } catch {
      // Ignore transient rotation errors
    }
  }

  private sanitizeField(value: string | undefined, maxLen: number): string | undefined {
    if (value === undefined) return undefined;
    return value.replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ').trim().slice(0, maxLen);
  }

  public record(input: {
    source: LogSource;
    level: LogLevel;
    action: string;
    message: string;
    username?: string;
    clientIp?: string;
    share?: string;
  }): LogEntry {
    const entry: LogEntry = {
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      source: input.source,
      level: input.level,
      action: this.sanitizeField(input.action, 80) || 'event',
      message: this.sanitizeField(input.message, 600) || '',
      username: this.sanitizeField(input.username, 64),
      clientIp: this.sanitizeField(input.clientIp, 64),
      share: this.sanitizeField(input.share, 64),
    };

    this.entries.push(entry);
    if (this.entries.length > MAX_BUFFER) {
      this.entries.splice(0, this.entries.length - MAX_BUFFER);
    }

    try {
      fs.appendFileSync(this.auditFilePath, `${JSON.stringify(entry)}\n`, {
        encoding: 'utf-8',
        mode: 0o640,
      });
      this.writesSinceRotationCheck += 1;
      if (this.writesSinceRotationCheck >= ROTATION_CHECK_INTERVAL) {
        this.writesSinceRotationCheck = 0;
        this.compactAuditFileIfNeeded();
      }
    } catch {
      // Non-fatal if log dir temporarily read-only
    }

    this.emit('log', entry);
    return entry;
  }

  private compactAuditFileIfNeeded(): void {
    try {
      const stat = fs.statSync(this.auditFilePath);
      if (stat.size < MAX_AUDIT_FILE_BYTES) return;
      const tmpPath = `${this.auditFilePath}.tmp`;
      const body =
        this.entries.length > 0
          ? `${this.entries.map((e) => JSON.stringify(e)).join('\n')}\n`
          : '';
      fs.writeFileSync(tmpPath, body, { encoding: 'utf-8', mode: 0o640 });
      fs.renameSync(tmpPath, this.auditFilePath);
    } catch {
      // Non-fatal compaction failure
    }
  }

  public getRecent(options?: {
    limit?: number;
    source?: string;
    level?: string;
    search?: string;
  }): LogEntry[] {
    let filtered = this.entries;

    if (options?.source && options.source !== 'all') {
      filtered = filtered.filter((e) => e.source === options.source);
    }
    if (options?.level && options.level !== 'all') {
      filtered = filtered.filter((e) => e.level === options.level);
    }
    if (options?.search && options.search.trim().length > 0) {
      const q = options.search.trim().toLowerCase();
      filtered = filtered.filter(
        (e) =>
          e.message.toLowerCase().includes(q) ||
          e.action.toLowerCase().includes(q) ||
          (e.username && e.username.toLowerCase().includes(q)) ||
          (e.share && e.share.toLowerCase().includes(q)) ||
          (e.clientIp && e.clientIp.toLowerCase().includes(q))
      );
    }

    const limit = Math.min(Math.max(options?.limit ?? 200, 1), MAX_BUFFER);
    return filtered.slice(-limit);
  }

  public clearBuffer(): void {
    this.entries = [];
  }

  public shutdown(): void {
    for (const w of this.watchers) {
      w.close();
    }
    this.watchers = [];
  }
}

export const logEngine = new SambaLogEngine();
