import React from 'react';
import { Check, Circle } from 'lucide-react';

export interface PasswordRuleResult {
  id: string;
  label: string;
  passed: boolean;
}

export function evaluatePasswordRules(password: string, username?: string): PasswordRuleResult[] {
  const cleanUser = username?.trim().toLowerCase() ?? '';
  const rules: PasswordRuleResult[] = [
    { id: 'length', label: 'Mínimo de 8 caracteres', passed: password.length >= 8 },
    { id: 'upper', label: 'Letra maiúscula (A–Z)', passed: /[A-Z]/.test(password) },
    { id: 'lower', label: 'Letra minúscula (a–z)', passed: /[a-z]/.test(password) },
    { id: 'digit', label: 'Número (0–9)', passed: /[0-9]/.test(password) },
    {
      id: 'special',
      label: 'Caractere especial (!@#$%&*)',
      passed: /[^A-Za-z0-9\s]/.test(password),
    },
    { id: 'nospace', label: 'Sem espaços em branco', passed: password.length > 0 && !/\s/.test(password) },
  ];

  if (cleanUser.length >= 3) {
    rules.push({
      id: 'nouser',
      label: 'Não conter o nome de usuário',
      passed: password.length > 0 && !password.toLowerCase().includes(cleanUser),
    });
  }

  return rules;
}

export function isStrongPassword(password: string, username?: string): boolean {
  return evaluatePasswordRules(password, username).every((r) => r.passed);
}

export function generateStrongPassword(length = 12, username?: string): string {
  const safeLength = Math.max(12, length);
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const symbols = '!@#$%&*';
  const all = upper + lower + digits + symbols;
  const cleanUser = username?.trim().toLowerCase() ?? '';

  const pick = (charset: string) => {
    const buf = new Uint32Array(1);
    window.crypto.getRandomValues(buf);
    return charset[buf[0] % charset.length];
  };

  for (let attempt = 0; attempt < 10; attempt += 1) {
    const chars = [pick(upper), pick(lower), pick(digits), pick(symbols)];
    while (chars.length < safeLength) {
      chars.push(pick(all));
    }

    for (let i = chars.length - 1; i > 0; i -= 1) {
      const buf = new Uint32Array(1);
      window.crypto.getRandomValues(buf);
      const j = buf[0] % (i + 1);
      const tmp = chars[i];
      chars[i] = chars[j];
      chars[j] = tmp;
    }

    const candidate = chars.join('');
    if (cleanUser.length < 3 || !candidate.toLowerCase().includes(cleanUser)) {
      return candidate;
    }
  }

  // Fallback guaranteed safe return
  return generateStrongPassword(safeLength);
}

export function PasswordStrengthChecklist({
  password,
  username,
}: {
  password: string;
  username?: string;
}) {
  const rules = evaluatePasswordRules(password, username);
  const passedCount = rules.filter((r) => r.passed).length;

  return (
    <div className="mt-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-3">
      <div className="flex items-center justify-between text-xs mb-2">
        <span className="font-medium text-slate-700 dark:text-slate-300">
          Requisitos de senha forte
        </span>
        <span
          className={`font-mono tabular-nums font-medium ${
            passedCount === rules.length
              ? 'text-emerald-700 dark:text-emerald-400'
              : 'text-slate-500 dark:text-slate-400'
          }`}
        >
          {passedCount}/{rules.length}
        </span>
      </div>
      <ul className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1.5 text-xs">
        {rules.map((rule) => (
          <li
            key={rule.id}
            className={`flex items-center gap-1.5 ${
              rule.passed
                ? 'text-emerald-700 dark:text-emerald-400'
                : 'text-slate-500 dark:text-slate-400'
            }`}
          >
            {rule.passed ? (
              <Check className="h-3.5 w-3.5 shrink-0" />
            ) : (
              <Circle className="h-3 w-3 shrink-0 opacity-50" />
            )}
            <span>{rule.label}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
