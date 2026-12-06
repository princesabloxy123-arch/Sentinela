import { useState } from 'react';
import { Eye, EyeOff, KeyRound, Lock, ShieldCheck } from 'lucide-react';

interface TrialLockScreenProps {
  passcodeConfigured: boolean;
  onUnlocked: (unlockToken: string) => void;
}

export function TrialLockScreen({
  passcodeConfigured,
  onUnlocked,
}: TrialLockScreenProps) {
  const [password, setPassword] = useState<string>('');
  const [showPassword, setShowPassword] = useState<boolean>(false);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [error, setError] = useState<string | undefined>();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password.trim()) return;
    setSubmitting(true);
    setError(undefined);

    try {
      const endpoint = passcodeConfigured
        ? '/api/trial/unlock'
        : '/api/trial/bootstrap-passcode';
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: password.trim() }),
      });
      const data = (await res.json()) as {
        ok?: boolean;
        unlockToken?: string;
        error?: string;
      };
      if (!res.ok || !data.ok || !data.unlockToken) {
        throw new Error(data.error || 'Não foi possível desbloquear.');
      }
      setPassword('');
      onUnlocked(data.unlockToken);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Senha incorreta.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#060911]/98 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="trial-lock-title"
    >
      <div className="w-full max-w-md rounded-2xl border border-slate-700/90 bg-[#0B0F17] p-7 shadow-2xl">
        <div className="flex flex-col items-center text-center">
          <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-amber-500/40 bg-amber-500/10">
            <Lock className="h-7 w-7 text-amber-400" />
          </div>

          <p className="mt-4 font-mono text-[11px] font-semibold tracking-wider text-sky-400 uppercase">
            SentinelaWeb · Raimundo Netto MP
          </p>

          <h2
            id="trial-lock-title"
            className="mt-1.5 font-display text-xl font-bold text-slate-100"
          >
            {passcodeConfigured
              ? 'Tempo de Degustação Encerrado'
              : 'Bloqueio Ativo · Definir Senha'}
          </h2>

          <p className="mt-2 text-xs leading-relaxed text-slate-400">
            {passcodeConfigured
              ? 'Os 20 minutos gratuitos de degustação terminaram. Digite a senha de liberação para desbloquear e continuar usando a plataforma.'
              : 'O período de degustação de 20 minutos encerrou e nenhuma senha de desbloqueio foi gravada ainda no servidor. Defina agora a senha de proteção para liberar o acesso.'}
          </p>
        </div>

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <div>
            <label
              htmlFor="trial-unlock-password"
              className="block text-xs font-medium text-slate-300"
            >
              {passcodeConfigured
                ? 'Senha de Desbloqueio'
                : 'Nova Senha de Desbloqueio (mín. 6 caracteres)'}
            </label>
            <div className="relative mt-1.5">
              <KeyRound className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-500" />
              <input
                id="trial-unlock-password"
                type={showPassword ? 'text' : 'password'}
                required
                autoFocus
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={
                  passcodeConfigured
                    ? 'Digite a senha para liberar a tela'
                    : 'Digite a senha de proteção'
                }
                className="w-full rounded-lg border border-slate-700 bg-[#111827] py-2.5 pr-10 pl-9 text-sm text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPassword((v) => !v)}
                aria-label={showPassword ? 'Ocultar senha' : 'Mostrar senha'}
                className="absolute top-1/2 right-2.5 -translate-y-1/2 rounded p-1 text-slate-400 hover:text-slate-200"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          {error && (
            <div className="rounded-lg border border-red-500/40 bg-red-950/35 px-3.5 py-2 text-xs text-red-200">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting || !password.trim()}
            className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <ShieldCheck className="h-4 w-4" />
            <span>
              {submitting
                ? 'Verificando...'
                : passcodeConfigured
                ? 'Desbloquear Plataforma'
                : 'Definir Senha e Desbloquear'}
            </span>
          </button>
        </form>

        <p className="mt-4 text-center text-[11px] text-slate-500">
          Proteção de acesso e controle de sessão validados pelo servidor SentinelaWeb.
        </p>
      </div>
    </div>
  );
}
