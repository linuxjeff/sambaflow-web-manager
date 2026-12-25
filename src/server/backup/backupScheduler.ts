import { logEngine } from '../samba/logWatcher.ts';
import {
  createLocalBackupFile,
  purgeExpiredTicketsAndUploads,
  runRemotePushBackup,
} from './backupEngine.ts';
import {
  getDefaultBackupPassword,
  loadBackupConfig,
  updateBackupConfig,
  type StoredScheduleConfig,
} from './backupStorage.ts';

const SCHEDULER_TICK_MS = 30_000; // Check every 30s
let schedulerTimer: NodeJS.Timeout | null = null;
let jobRunning = false;
let lastTriggeredSlotKey = '';

function isScheduleDue(schedule: StoredScheduleConfig, now: Date): { due: boolean; slotKey: string } {
  if (!schedule.enabled) return { due: false, slotKey: '' };

  if (schedule.frequency === 'interval') {
    const hours = Math.max(1, Math.min(168, Math.floor(schedule.intervalHours || 24)));
    const intervalMs = hours * 60 * 60 * 1000;
    const lastMs = schedule.lastRunAt ? Date.parse(schedule.lastRunAt) : 0;
    if (!lastMs || Number.isNaN(lastMs)) {
      // Wait for the configured interval after enabling (updatedAt)
      const updatedMs = schedule.updatedAt ? Date.parse(schedule.updatedAt) : 0;
      if (updatedMs && !Number.isNaN(updatedMs) && now.getTime() - updatedMs >= intervalMs) {
        return { due: true, slotKey: `interval-${Math.floor(now.getTime() / 60_000)}` };
      }
      return { due: false, slotKey: '' };
    }
    if (now.getTime() - lastMs >= intervalMs) {
      return { due: true, slotKey: `interval-${Math.floor(now.getTime() / 60_000)}` };
    }
    return { due: false, slotKey: '' };
  }

  const [hhStr, mmStr] = (schedule.timeOfDay || '02:00').split(':');
  const targetH = Math.max(0, Math.min(23, Number(hhStr) || 0));
  const targetM = Math.max(0, Math.min(59, Number(mmStr) || 0));

  if (now.getHours() !== targetH || now.getMinutes() !== targetM) {
    return { due: false, slotKey: '' };
  }

  if (schedule.frequency === 'weekly') {
    const allowedDays =
      Array.isArray(schedule.daysOfWeek) && schedule.daysOfWeek.length > 0
        ? schedule.daysOfWeek
        : [0];
    if (!allowedDays.includes(now.getDay())) {
      return { due: false, slotKey: '' };
    }
  }

  const slotKey = `${now.getFullYear()}-${now.getMonth() + 1}-${now.getDate()}-${targetH}:${targetM}`;
  if (slotKey === lastTriggeredSlotKey) {
    return { due: false, slotKey };
  }

  // Also check lastRunAt in case server restarted during the same minute
  if (schedule.lastRunAt) {
    const lastDate = new Date(schedule.lastRunAt);
    if (
      lastDate.getFullYear() === now.getFullYear() &&
      lastDate.getMonth() === now.getMonth() &&
      lastDate.getDate() === now.getDate() &&
      lastDate.getHours() === targetH &&
      lastDate.getMinutes() === targetM
    ) {
      return { due: false, slotKey };
    }
  }

  return { due: true, slotKey };
}

export async function executeScheduledBackupNow(triggeredBy = 'agendador-automatico'): Promise<void> {
  if (jobRunning) return;
  jobRunning = true;
  try {
    const cfg = loadBackupConfig();
    const defaultPassword = getDefaultBackupPassword();
    const encrypt = Boolean(defaultPassword);

    const { record, fullPath } = await createLocalBackupFile({
      source: 'scheduled',
      encrypt,
      password: defaultPassword || undefined,
      includeShareFiles: cfg.schedule.includeShareFiles,
      triggeredBy,
      retentionCount: cfg.schedule.localRetentionCount,
      recordHistory: true,
    });

    updateBackupConfig((draft) => {
      draft.schedule.lastRunAt = new Date().toISOString();
    });

    logEngine.record({
      source: 'panel',
      level: 'audit',
      username: triggeredBy,
      action: 'backup.scheduled_completed',
      message: `Backup automático concluído: "${record.filename}" (${encrypt ? 'criptografado' : 'sem criptografia'}).`,
    });

    if (cfg.schedule.pushToRemote && cfg.remote.type !== 'none') {
      await runRemotePushBackup({
        triggeredBy,
        existingLocalFilePath: fullPath,
        existingFilename: record.filename,
        existingEncrypted: encrypt,
      });
    }
  } catch (err) {
    logEngine.record({
      source: 'panel',
      level: 'error',
      username: triggeredBy,
      action: 'backup.scheduled_failed',
      message: `Falha no backup automático: ${err instanceof Error ? err.message : String(err)}`,
    });
  } finally {
    jobRunning = false;
  }
}

async function schedulerTick(): Promise<void> {
  purgeExpiredTicketsAndUploads();

  if (jobRunning) return;
  const cfg = loadBackupConfig();
  const now = new Date();
  const check = isScheduleDue(cfg.schedule, now);
  if (!check.due) return;

  lastTriggeredSlotKey = check.slotKey;
  await executeScheduledBackupNow('agendador-automatico');
}

export function startBackupScheduler(): void {
  if (schedulerTimer) return;
  schedulerTimer = setInterval(() => {
    void schedulerTick();
  }, SCHEDULER_TICK_MS);
  if (typeof schedulerTimer.unref === 'function') {
    schedulerTimer.unref();
  }
}

export function stopBackupScheduler(): void {
  if (schedulerTimer) {
    clearInterval(schedulerTimer);
    schedulerTimer = null;
  }
}
