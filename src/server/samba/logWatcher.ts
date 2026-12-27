import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  DEFAULT_LOG_RETENTION_DAYS,
  MAX_LOG_RETENTION_DAYS,
  MIN_LOG_RETENTION_DAYS,
  type LogEntry,
  type LogLevel,
  type LogSource,
  type LogStorageStats,
} from '../../shared/types.ts';
import { serverConfig } from '../config.ts';

const MAX_BUFFER = 1000;
const MAX_DAILY_FILE_BYTES = 25 * 1024 * 1024; // 25 MiB per daily file safety cap
const PRUNE_INTERVAL_MS = 6 * 60 * 60 * 1000; // Every 6 hours
const DAILY_FILE_RE = /^sambaguard-(\d{4}-\d{2}-\d{2})\.jsonl$/;
const HOSTNAME = os.hostname();

function toLocalDateKey(date: Date): string {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function parseDateKeyToLocalMidnightMs(dateKey: string): number {
  const [y, m, d] = dateKey.split('-').map((n) => Number.parseInt(n, 10));
  if (!Number.isFinite(y) || !Number.isFinite(m) || !Number.isFinite(d)) return Number.NaN;
  return new Date(y, m - 1, d, 0, 0, 0, 0).getTime();
}

function clampRetentionDays(days: number): number {
  if (!Number.isFinite(days)) return DEFAULT_LOG_RETENTION_DAYS;
  return Math.min(Math.max(Math.round(days), MIN_LOG_RETENTION_DAYS), MAX_LOG_RETENTION_DAYS);
}

class SambaLogEngine extends EventEmitter {
  private entries: LogEntry[] = [];
  private legacyAuditFilePath: string;
  private historyDirPath: string;
  private retentionDays: number = DEFAULT_LOG_RETENTION_DAYS;
  private fileOffsets = new Map<string, number>();
  private watchers: fs.FSWatcher[] = [];
  private pruneTimer: NodeJS.Timeout | null = null;

  constructor() {
    super();
    fs.mkdirSync(serverConfig.logDirPath, { recursive: true, mode: 0o750 });
    this.legacyAuditFilePath = path.join(serverConfig.logDirPath, 'sambaguard-events.jsonl');
    this.historyDirPath = path.join(serverConfig.logDirPath, 'history');
    fs.mkdirSync(this.historyDirPath, { recursive: true, mode: 0o750 });

    this.migrateLegacyFileIfNeeded();
    this.pruneExpiredLogs();
    this.hydrateFromDisk();
    this.watchLinuxLogFiles();

    this.pruneTimer = setInterval(() => {
      this.pruneExpiredLogs();
    }, PRUNE_INTERVAL_MS);
    this.pruneTimer.unref();
  }

  private getDailyFilePath(dateKey: string): string {
    return path.join(this.historyDirPath, `sambaguard-${dateKey}.jsonl`);
  }

  private listDailyFilesSorted(): Array<{ filename: string; dateKey: string; fullPath: string }> {
    try {
      const files = fs.readdirSync(this.historyDirPath);
      const parsed: Array<{ filename: string; dateKey: string; fullPath: string }> = [];
      for (const filename of files) {
        const match = DAILY_FILE_RE.exec(filename);
        if (!match) continue;
        parsed.push({
          filename,
          dateKey: match[1],
          fullPath: path.join(this.historyDirPath, filename),
        });
      }
      parsed.sort((a, b) => a.dateKey.localeCompare(b.dateKey));
      return parsed;
    } catch {
      return [];
    }
  }

  private migrateLegacyFileIfNeeded(): void {
    try {
      if (!fs.existsSync(this.legacyAuditFilePath)) return;
      if (this.listDailyFilesSorted().length > 0) return;

      const raw = fs.readFileSync(this.legacyAuditFilePath, 'utf-8');
      const lines = raw.split('\n').filter(Boolean);
      const buckets = new Map<string, string[]>();

      for (const line of lines) {
        try {
          const parsed = JSON.parse(line) as LogEntry;
          if (!parsed?.id || !parsed?.timestamp || !parsed?.message) continue;
          const dt = new Date(parsed.timestamp);
          if (Number.isNaN(dt.getTime())) continue;
          const key = toLocalDateKey(dt);
          const arr = buckets.get(key) ?? [];
          arr.push(JSON.stringify(parsed));
          buckets.set(key, arr);
        } catch {
          // Ignore malformed legacy line
        }
      }

      for (const [dateKey, serialized] of buckets.entries()) {
        fs.writeFileSync(this.getDailyFilePath(dateKey), `${serialized.join('\n')}\n`, {
          encoding: 'utf-8',
          mode: 0o640,
        });
      }
    } catch {
      // Non-fatal legacy migration error
    }
  }

  public getRetentionDays(): number {
    return this.retentionDays;
  }

  public configureRetention(days: number): { retentionDays: number; prunedFiles: number } {
    this.retentionDays = clampRetentionDays(days);
    const prunedFiles = this.pruneExpiredLogs();
    return { retentionDays: this.retentionDays, prunedFiles };
  }

  public pruneExpiredLogs(): number {
    const today = new Date();
    const todayMidnight = new Date(
      today.getFullYear(),
      today.getMonth(),
      today.getDate(),
      0,
      0,
      0,
      0
    ).getTime();
    const cutoffMidnight = todayMidnight - (this.retentionDays - 1) * 24 * 60 * 60 * 1000;
    const cutoffEventMs = Date.now() - this.retentionDays * 24 * 60 * 60 * 1000;

    let prunedFiles = 0;
    for (const file of this.listDailyFilesSorted()) {
      const fileMidnight = parseDateKeyToLocalMidnightMs(file.dateKey);
      if (Number.isFinite(fileMidnight) && fileMidnight < cutoffMidnight) {
        try {
          fs.unlinkSync(file.fullPath);
          prunedFiles += 1;
        } catch {
          // Ignore unlink race
        }
      }
    }

    if (this.entries.length > 0) {
      this.entries = this.entries.filter((e) => {
        const ts = Date.parse(e.timestamp);
        return Number.isNaN(ts) || ts >= cutoffEventMs;
      });
    }

    return prunedFiles;
  }

  private readEntriesFromFile(filePath: string): LogEntry[] {
    const result: LogEntry[] = [];
    try {
      const content = fs.readFileSync(filePath, 'utf-8');
      const lines = content.split('\n');
      for (const line of lines) {
        if (!line) continue;
        try {
          const parsed = JSON.parse(line) as LogEntry;
          if (parsed && parsed.id && parsed.timestamp && parsed.message) {
            result.push(parsed);
          }
        } catch {
          // Skip malformed line
        }
      }
    } catch {
      // Ignore transient read error
    }
    return result;
  }

  private hydrateFromDisk(): void {
    const files = this.listDailyFilesSorted();
    const collected: LogEntry[] = [];

    // Read from newest daily files backwards until we fill MAX_BUFFER
    for (let i = files.length - 1; i >= 0 && collected.length < MAX_BUFFER; i -= 1) {
      const fileEntries = this.readEntriesFromFile(files[i].fullPath);
      collected.unshift(...fileEntries);
    }

    if (collected.length > 0) {
      this.entries = collected.slice(-MAX_BUFFER);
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
    details?: Record<string, unknown>;
  }): LogEntry {
    const now = new Date();
    const entry: LogEntry = {
      id: crypto.randomUUID(),
      timestamp: now.toISOString(),
      source: input.source,
      level: input.level,
      action: this.sanitizeField(input.action, 80) || 'event',
      message: this.sanitizeField(input.message, 1200) || '',
      username: this.sanitizeField(input.username, 64),
      clientIp: this.sanitizeField(input.clientIp, 64),
      share: this.sanitizeField(input.share, 64),
      host: HOSTNAME,
      pid: process.pid,
      ...(input.details ? { details: input.details } : {}),
    };

    this.entries.push(entry);
    if (this.entries.length > MAX_BUFFER) {
      this.entries.splice(0, this.entries.length - MAX_BUFFER);
    }

    try {
      const dailyFile = this.getDailyFilePath(toLocalDateKey(now));
      let allowAppend = true;
      if (fs.existsSync(dailyFile)) {
        const stat = fs.statSync(dailyFile);
        if (stat.size >= MAX_DAILY_FILE_BYTES) {
          allowAppend = false;
        }
      }
      if (allowAppend) {
        fs.appendFileSync(dailyFile, `${JSON.stringify(entry)}\n`, {
          encoding: 'utf-8',
          mode: 0o640,
        });
      }
    } catch {
      // Non-fatal if log dir temporarily read-only
    }

    this.emit('log', entry);
    return entry;
  }

  private filterEntries(
    list: LogEntry[],
    options?: {
      source?: string;
      level?: string;
      search?: string;
    }
  ): LogEntry[] {
    let filtered = list;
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
          e.id.toLowerCase().includes(q) ||
          (e.username && e.username.toLowerCase().includes(q)) ||
          (e.share && e.share.toLowerCase().includes(q)) ||
          (e.clientIp && e.clientIp.toLowerCase().includes(q)) ||
          (e.host && e.host.toLowerCase().includes(q))
      );
    }
    return filtered;
  }

  public getRecent(options?: {
    limit?: number;
    source?: string;
    level?: string;
    search?: string;
  }): LogEntry[] {
    const filtered = this.filterEntries(this.entries, options);
    const limit = Math.min(Math.max(options?.limit ?? 200, 1), MAX_BUFFER);
    return filtered.slice(-limit);
  }

  public queryLogs(options?: {
    days?: number | 'all';
    limit?: number;
    source?: string;
    level?: string;
    search?: string;
  }): LogEntry[] {
    const requestedDays =
      options?.days === 'all' || options?.days === undefined
        ? this.retentionDays
        : Math.min(Math.max(Math.round(options.days), 1), this.retentionDays);

    const today = new Date();
    const todayMidnight = new Date(
      today.getFullYear(),
      today.getMonth(),
      today.getDate(),
      0,
      0,
      0,
      0
    ).getTime();
    const minMidnight = todayMidnight - (requestedDays - 1) * 24 * 60 * 60 * 1000;
    const minTimestampMs = Date.now() - requestedDays * 24 * 60 * 60 * 1000;

    const files = this.listDailyFilesSorted().filter((f) => {
      const ms = parseDateKeyToLocalMidnightMs(f.dateKey);
      return Number.isFinite(ms) && ms >= minMidnight;
    });

    const seenIds = new Set<string>();
    const combined: LogEntry[] = [];

    for (const file of files) {
      const fileEntries = this.readEntriesFromFile(file.fullPath);
      for (const entry of fileEntries) {
        if (seenIds.has(entry.id)) continue;
        const ts = Date.parse(entry.timestamp);
        if (!Number.isNaN(ts) && ts < minTimestampMs) continue;
        seenIds.add(entry.id);
        combined.push(entry);
      }
    }

    // Merge any in-memory entries not yet flushed or from same window
    for (const entry of this.entries) {
      if (seenIds.has(entry.id)) continue;
      const ts = Date.parse(entry.timestamp);
      if (!Number.isNaN(ts) && ts < minTimestampMs) continue;
      seenIds.add(entry.id);
      combined.push(entry);
    }

    combined.sort((a, b) => a.timestamp.localeCompare(b.timestamp));

    const filtered = this.filterEntries(combined, options);
    const limit = Math.min(Math.max(options?.limit ?? 1000, 1), 20_000);
    return filtered.slice(-limit);
  }

  public getStorageStats(): LogStorageStats {
    const files = this.listDailyFilesSorted();
    let totalEventsStored = 0;
    let totalSizeBytes = 0;
    let oldestTimestamp: string | null = null;
    let newestTimestamp: string | null = null;

    for (const file of files) {
      try {
        const stat = fs.statSync(file.fullPath);
        totalSizeBytes += stat.size;
        const raw = fs.readFileSync(file.fullPath, 'utf-8');
        const lines = raw.split('\n').filter(Boolean);
        totalEventsStored += lines.length;
        if (!oldestTimestamp && lines.length > 0) {
          try {
            const first = JSON.parse(lines[0]) as LogEntry;
            if (first?.timestamp) oldestTimestamp = first.timestamp;
          } catch {
            // Ignore malformed first line
          }
        }
        if (lines.length > 0) {
          try {
            const last = JSON.parse(lines[lines.length - 1]) as LogEntry;
            if (last?.timestamp) newestTimestamp = last.timestamp;
          } catch {
            // Ignore malformed last line
          }
        }
      } catch {
        // Ignore transient file error
      }
    }

    return {
      storedDaysCount: files.length,
      totalEventsStored,
      totalSizeBytes,
      oldestTimestamp,
      newestTimestamp,
      logDirPath: this.historyDirPath,
    };
  }

  public clearBuffer(): void {
    this.entries = [];
  }

  public shutdown(): void {
    if (this.pruneTimer) {
      clearInterval(this.pruneTimer);
      this.pruneTimer = null;
    }
    for (const w of this.watchers) {
      w.close();
    }
    this.watchers = [];
  }
}

export const logEngine = new SambaLogEngine();
