import React, { useState } from 'react';
import { AlertTriangle, Clock, RotateCcw, Save, Users, X } from 'lucide-react';
import {
  type AuthenticatedUser,
  type GlobalSessionPolicy,
  MAX_MAX_CONCURRENT_SESSIONS,
  MAX_SESSION_IDLE_TIMEOUT_MINUTES,
  MIN_MAX_CONCURRENT_SESSIONS,
  MIN_SESSION_IDLE_TIMEOUT_MINUTES,
  SESSION_MAX_LIFETIME_HOURS,
} from '../../../shared/types';
import { apiRequest } from '../../services/api';

export const IDLE_TIMEOUT_PRESETS = [
  { label: '15 min', value: 15 },
  { label: '30 min', value: 30 },
  { label: '60 min', value: 60 },
  { label: '120 min', value: 120 },
  { label: '240 min', value: 240 },
  { label: 'Desativado', value: 0 },
];

export const CONCURRENT_SESSION_PRESETS = [
  { label: '1', value: 1 },
  { label: '2', value: 2 },
  { label: '3', value: 3 },
  { label: '5', value: 5 },
  { label: '10', value: 10 },
  { label: 'Ilimitado', value: 0 },
];

export function formatIdleLabel(minutes: number): string {
  if (minutes === 0) return 'Desativado';
  return `${minutes} min`;
}

export function formatConcurrentLabel(max: number): string {
  if (max === 0) return 'Ilimitado';
  return `Máx. ${max}x`;
}

export function validateIdleInput(raw: string): { valid: true; value: number } | { valid: false; error: string } {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return {
      valid: false,
      error: `Informe 0 (desativado) ou um inteiro entre ${MIN_SESSION_IDLE_TIMEOUT_MINUTES} e ${MAX_SESSION_IDLE_TIMEOUT_MINUTES} minutos.`,
    };
  }
  const num = Number(trimmed);
  if (num !== 0 && (num < MIN_SESSION_IDLE_TIMEOUT_MINUTES || num > MAX_SESSION_IDLE_TIMEOUT_MINUTES)) {
    return {
      valid: false,
      error: `O tempo de inatividade deve ser 0 (desativado) ou entre ${MIN_SESSION_IDLE_TIMEOUT_MINUTES} e ${MAX_SESSION_IDLE_TIMEOUT_MINUTES} minutos.`,
    };
  }
  return { valid: true, value: num };
}

export function validateConcurrentInput(raw: string): { valid: true; value: number } | { valid: false; error: string } {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return {
      valid: false,
      error: `Informe 0 (ilimitado) ou um inteiro entre ${MIN_MAX_CONCURRENT_SESSIONS} e ${MAX_MAX_CONCURRENT_SESSIONS}.`,
    };
  }
  const num = Number(trimmed);
  if (num !== 0 && (num < MIN_MAX_CONCURRENT_SESSIONS || num > MAX_MAX_CONCURRENT_SESSIONS)) {
    return {
      valid: false,
      error: `O limite simultâneo deve ser 0 (ilimitado) ou entre ${MIN_MAX_CONCURRENT_SESSIONS} e ${MAX_MAX_CONCURRENT_SESSIONS}.`,
    };
  }
  return { valid: true, value: num };
}

export function SessionPolicyModal({
  user,
  globalPolicy,
  token,
  onClose,
  onSaved,
}: {
  user: AuthenticatedUser;
  globalPolicy: GlobalSessionPolicy;
  token: string;
  onClose: () => void;
  onSaved: (result: {
    user: AuthenticatedUser;
    evictedSessionsCount: number;
    idleExpiredCount: number;
  }) => void;
}) {
  const [idleMode, setIdleMode] = useState<'global' | 'custom'>(
    user.sessionIdleTimeoutMinutes === null ? 'global' : 'custom'
  );
  const [idleValue, setIdleValue] = useState<string>(
    String(
      user.sessionIdleTimeoutMinutes !== null
        ? user.sessionIdleTimeoutMinutes
        : globalPolicy.sessionIdleTimeoutMinutes
    )
  );

  const [maxMode, setMaxMode] = useState<'global' | 'custom'>(
    user.maxConcurrentSessions === null ? 'global' : 'custom'
  );
  const [maxValue, setMaxValue] = useState<string>(
    String(
      user.maxConcurrentSessions !== null
        ? user.maxConcurrentSessions
        : globalPolicy.maxConcurrentSessions
    )
  );

  const [confirmReset, setConfirmReset] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const hasAnyCustom = idleMode === 'custom' || maxMode === 'custom';

  const previewIdle =
    idleMode === 'global'
      ? globalPolicy.sessionIdleTimeoutMinutes
      : (() => {
          const parsed = validateIdleInput(idleValue);
          return parsed.valid ? parsed.value : globalPolicy.sessionIdleTimeoutMinutes;
        })();

  const previewMax =
    maxMode === 'global'
      ? globalPolicy.maxConcurrentSessions
      : (() => {
          const parsed = validateConcurrentInput(maxValue);
          return parsed.valid ? parsed.value : globalPolicy.maxConcurrentSessions;
        })();

  const submitPolicy = async (nextIdle: number | null, nextMax: number | null) => {
    setSaving(true);
    setError(null);
    try {
      const res = await apiRequest<{
        user: AuthenticatedUser;
        evictedSessionsCount: number;
        idleExpiredCount: number;
      }>(`/api/rbac/users/${user.id}/session-policy`, {
        method: 'PUT',
        token,
        body: {
          sessionIdleTimeoutMinutes: nextIdle,
          maxConcurrentSessions: nextMax,
        },
      });
      onSaved(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erro ao salvar regra individual de sessão.');
    } finally {
      setSaving(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (saving) return;
    setError(null);

    let resolvedIdle: number | null = null;
    if (idleMode === 'custom') {
      const check = validateIdleInput(idleValue);
      if (!check.valid) {
        setError(check.error);
        return;
      }
      resolvedIdle = check.value;
    }

    let resolvedMax: number | null = null;
    if (maxMode === 'custom') {
      const check = validateConcurrentInput(maxValue);
      if (!check.valid) {
        setError(check.error);
        return;
      }
      resolvedMax = check.value;
    }

    await submitPolicy(resolvedIdle, resolvedMax);
  };

  const handleResetToGlobal = async () => {
    if (saving) return;
    await submitPolicy(null, null);
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="session-policy-modal-title"
      className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4"
    >
      <div className="w-full max-w-xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-xl max-h-[90vh] flex flex-col">
        <div className="flex items-start justify-between gap-3 px-6 py-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h3
              id="session-policy-modal-title"
              className="text-base font-semibold text-slate-900 dark:text-white"
            >
              Regra de sessão — <span className="font-mono">{user.username}</span>
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {user.fullName} · Personalize cada regra de forma independente ou herde o padrão global.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Fechar modal"
            className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <form onSubmit={handleSave} className="p-6 space-y-5 overflow-y-auto">
          {error && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-red-200 dark:border-red-900/70 bg-red-50 dark:bg-red-950/40 px-3.5 py-2.5 text-xs text-red-700 dark:text-red-300"
            >
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {/* Effective Summary Bar */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 px-4 py-3 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-slate-600 dark:text-slate-400">Regra efetiva aplicada:</span>
            <span className="font-mono font-semibold text-slate-900 dark:text-white">
              {formatIdleLabel(previewIdle)} · {formatConcurrentLabel(previewMax)}
            </span>
          </div>

          {/* Rule 1: Idle timeout */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Clock className="h-4 w-4 text-sky-700 dark:text-sky-400" />
                <div>
                  <div className="text-xs font-semibold text-slate-900 dark:text-white">
                    Tempo de inatividade
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    Padrão global atual: {formatIdleLabel(globalPolicy.sessionIdleTimeoutMinutes)}
                  </div>
                </div>
              </div>

              <div className="inline-flex rounded-md bg-slate-100 dark:bg-slate-800 p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setIdleMode('global');
                    setConfirmReset(false);
                  }}
                  className={`px-2.5 py-1 rounded font-medium transition-colors ${
                    idleMode === 'global'
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  Padrão global
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setIdleMode('custom');
                    setConfirmReset(false);
                  }}
                  className={`px-2.5 py-1 rounded font-medium transition-colors ${
                    idleMode === 'custom'
                      ? 'bg-sky-700 text-white shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  Personalizar
                </button>
              </div>
            </div>

            {idleMode === 'custom' && (
              <div className="space-y-2.5 pt-2 border-t border-slate-100 dark:border-slate-800">
                <div className="flex flex-wrap gap-1.5">
                  {IDLE_TIMEOUT_PRESETS.map((preset) => {
                    const active = idleValue.trim() === String(preset.value);
                    return (
                      <button
                        key={preset.value}
                        type="button"
                        onClick={() => setIdleValue(String(preset.value))}
                        className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                          active
                            ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/60 text-sky-800 dark:text-sky-300'
                            : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                        }`}
                      >
                        {preset.label}
                      </button>
                    );
                  })}
                </div>
                <div className="flex items-center gap-2">
                  <input
                    type="number"
                    min={0}
                    max={MAX_SESSION_IDLE_TIMEOUT_MINUTES}
                    step={1}
                    value={idleValue}
                    onChange={(e) => setIdleValue(e.target.value)}
                    className="w-28 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm font-mono text-slate-900 dark:text-slate-100"
                  />
                  <span className="text-xs text-slate-500 dark:text-slate-400">
                    minutos (0 = desativado, mantém limite máximo de {SESSION_MAX_LIFETIME_HOURS}h; ou 5–720)
                  </span>
                </div>
              </div>
            )}
          </div>

          {/* Rule 2: Max concurrent sessions */}
          <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Users className="h-4 w-4 text-sky-700 dark:text-sky-400" />
                <div>
                  <div className="text-xs font-semibold text-slate-900 dark:text-white">
                    Sessões simultâneas
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    Padrão global atual: {formatConcurrentLabel(globalPolicy.maxConcurrentSessions)}
                  </div>
                </div>
              </div>

              <div className="inline-flex rounded-md bg-slate-100 dark:bg-slate-800 p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setMaxMode('global');
                    setConfirmReset(false);
                  }}
                  className={`px-2.5 py-1 rounded font-medium transition-colors ${
                    maxMode === 'global'
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-white shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  Padrão global
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMaxMode('custom');
                    setConfirmReset(false);
                  }}
                  className={`px-2.5 py-1 rounded font-medium transition-colors ${
                    maxMode === 'custom'
                      ? 'bg-sky-700 text-white shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  Personalizar
                </button>
              </div>
            </div>

            {maxMode === 'custom' && (
              <div className="space-y-2.5 pt-2 border-t border-slate-100 dark:border-slate-800">
                <div className="flex flex-wrap gap-1.5">
                  {CONCURRENT_SESSION_PRESETS.map((preset) => {
                    const active = maxValue.trim() === String(preset.value);
                    return (
                      <button
                        key={preset.value}
                        type="button"
                        onClick={() => setMaxValue(String(preset.value))}
                        className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                          active
                            ? 'border-sky-600 bg-sky-50 dark:bg-sky-950/60 text-sky-800 dark:text-sky-300'
                            : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                        }`}
                      >
                        {preset.label}
                      </button>
                    );
                  })}
                </div>
                <div className="flex items-center gap-2">
                  <input
                    type="number"
                    min={0}
                    max={MAX_MAX_CONCURRENT_SESSIONS}
                    step={1}
                    value={maxValue}
                    onChange={(e) => setMaxValue(e.target.value)}
                    className="w-28 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-3 py-1.5 text-sm font-mono text-slate-900 dark:text-slate-100"
                  />
                  <span className="text-xs text-slate-500 dark:text-slate-400">
                    sessões simultâneas (0 = ilimitado; ou 1–20)
                  </span>
                </div>
              </div>
            )}
          </div>

          {/* Inline confirmation for 1-click reset to global */}
          {confirmReset && (
            <div className="rounded-lg border border-amber-200 dark:border-amber-900/70 bg-amber-50 dark:bg-amber-950/40 px-4 py-3 space-y-2.5">
              <div className="text-xs text-amber-900 dark:text-amber-200">
                Confirmar retorno de <strong className="font-mono">{user.username}</strong> ao padrão global (
                {formatIdleLabel(globalPolicy.sessionIdleTimeoutMinutes)} ·{' '}
                {formatConcurrentLabel(globalPolicy.maxConcurrentSessions)})? Sessões excedentes serão encerradas imediatamente.
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => void handleResetToGlobal()}
                  className="rounded-md bg-amber-700 hover:bg-amber-800 px-3 py-1.5 text-xs font-medium text-white disabled:opacity-60"
                >
                  {saving ? 'Aplicando...' : 'Confirmar padrão global'}
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmReset(false)}
                  className="rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Cancelar
                </button>
              </div>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2.5 pt-3 border-t border-slate-200 dark:border-slate-800">
            <div>
              {(hasAnyCustom ||
                user.sessionIdleTimeoutMinutes !== null ||
                user.maxConcurrentSessions !== null) &&
                !confirmReset && (
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => setConfirmReset(true)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    Voltar ao padrão global
                  </button>
                )}
            </div>

            <div className="flex items-center gap-2.5">
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-slate-300 dark:border-slate-700 px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-300"
              >
                Cancelar
              </button>
              <button
                type="submit"
                disabled={saving}
                className="inline-flex items-center gap-1.5 rounded-lg bg-sky-700 hover:bg-sky-800 px-4 py-2 text-sm font-medium text-white disabled:opacity-60"
              >
                <Save className="h-4 w-4" />
                {saving ? 'Salvando...' : 'Salvar regra'}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
