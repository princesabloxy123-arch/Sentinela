import { CheckCircle2, Globe2, RefreshCw, ShieldAlert, X } from 'lucide-react';
import type { AttackVector, MonitoredTarget } from '../types/security';

interface ScanFloatingWindowProps {
  open: boolean;
  isScanning: boolean;
  scanTargetLabel: string;
  scanPhase: number;
  scanError?: string;
  activeTarget?: MonitoredTarget;
  attacks: AttackVector[];
  onClose: () => void;
  onSelectAttack: (attackId: string) => void;
  onNavigateTab: (tab: 'ataques' | 'portas' | 'scripts') => void;
}

const SCAN_STEPS = [
  'Resolvendo DNS e endereço IP público',
  'Identificando país e provedor de hospedagem',
  'Varrendo 13 portas TCP, HTTP/HTTPS e TLS',
  'Mapeando países e rotas de ataque no globo 3D',
];

export function ScanFloatingWindow({
  open,
  isScanning,
  scanTargetLabel,
  scanPhase,
  scanError,
  activeTarget,
  attacks,
  onClose,
  onSelectAttack,
  onNavigateTab,
}: ScanFloatingWindowProps) {
  if (!open) return null;

  const openPortsCount =
    activeTarget?.telemetry?.ports.filter((p) => p.status === 'open').length ?? 0;

  // Deduplicate countries while preserving highest severity mention
  const uniqueCountries = Array.from(
    new Map(attacks.map((atk) => [atk.originCountry, atk])).values(),
  );

  return (
    <aside
      role="dialog"
      aria-label="Janela flutuante de varredura ao vivo"
      className="fixed right-4 bottom-4 z-40 w-[400px] max-w-[calc(100vw-2rem)] rounded-xl border border-sky-500/45 bg-[#0B0F17] p-4 shadow-2xl"
    >
      {/* Header */}
      <div className="flex items-start justify-between gap-3 border-b border-slate-800 pb-3">
        <div className="flex items-center gap-2.5 min-w-0">
          {isScanning ? (
            <RefreshCw className="h-4 w-4 shrink-0 animate-spin text-sky-400" />
          ) : scanError ? (
            <ShieldAlert className="h-4 w-4 shrink-0 text-red-400" />
          ) : (
            <Globe2 className="h-4 w-4 shrink-0 text-emerald-400" />
          )}
          <div className="min-w-0">
            <h3 className="font-display text-sm font-semibold text-slate-100">
              {isScanning
                ? 'Varredura & Busca no Globo 3D'
                : scanError
                ? 'Falha na Varredura'
                : 'Resultado no Globo 3D'}
            </h3>
            <p className="truncate font-mono text-[11px] text-slate-400">
              {scanTargetLabel || activeTarget?.name || 'Alvo selecionado'}
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={onClose}
          aria-label="Fechar janela flutuante"
          className="rounded-md p-1 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-100"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Live Scan Checklist */}
      <div className="mt-3 space-y-2">
        {SCAN_STEPS.map((label, idx) => {
          const completed = !isScanning && !scanError ? true : idx < scanPhase;
          const active = isScanning && idx === scanPhase;
          return (
            <div
              key={label}
              className={`flex items-center gap-2.5 rounded-lg border px-3 py-1.5 text-xs ${
                active
                  ? 'border-sky-500/40 bg-sky-950/30 text-sky-200'
                  : completed
                  ? 'border-slate-800 bg-[#111827] text-slate-200'
                  : 'border-slate-800/60 bg-[#0B0F17] text-slate-500'
              }`}
            >
              {completed ? (
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
              ) : active ? (
                <RefreshCw className="h-3.5 w-3.5 shrink-0 animate-spin text-sky-400" />
              ) : (
                <span className="h-3.5 w-3.5 shrink-0 rounded-full border border-slate-700" />
              )}
              <span>{label}</span>
            </div>
          );
        })}
      </div>

      {/* Error feedback */}
      {!isScanning && scanError && (
        <div className="mt-3 rounded-lg border border-red-500/40 bg-red-950/30 px-3 py-2 text-xs text-red-200">
          {scanError}
        </div>
      )}

      {/* Results Summary + Attack Origin Countries */}
      {!isScanning && !scanError && activeTarget?.telemetry && (
        <div className="mt-3.5 space-y-3 border-t border-slate-800 pt-3">
          <div className="grid grid-cols-2 gap-2 text-xs">
            <div className="rounded-lg border border-slate-800 bg-[#111827] px-3 py-2">
              <p className="text-[11px] text-slate-400">País Hospedado</p>
              <p className="mt-0.5 truncate font-semibold text-slate-100">
                {activeTarget.telemetry.geo.country} ({activeTarget.telemetry.geo.countryCode})
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-[#111827] px-3 py-2">
              <p className="text-[11px] text-slate-400">Portas Abertas</p>
              <p className="mt-0.5 font-semibold text-slate-100 tabular-nums">
                {openPortsCount} {openPortsCount === 1 ? 'porta aberta' : 'portas abertas'}
              </p>
            </div>
          </div>

          {uniqueCountries.length > 0 && (
            <div>
              <p className="text-[11px] font-medium text-slate-300">
                Países de origem apontados no globo 3D (clique para focar):
              </p>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {uniqueCountries.map((atk) => (
                  <button
                    key={atk.id}
                    type="button"
                    onClick={() => onSelectAttack(atk.id)}
                    className="rounded-md border border-slate-700 bg-[#111827] px-2.5 py-1 text-[11px] font-medium text-slate-200 transition-colors hover:border-sky-500/60 hover:text-sky-300"
                  >
                    {atk.originCountry} · Porta {atk.targetPort}
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="flex flex-wrap gap-2 pt-1">
            <button
              type="button"
              onClick={() => onNavigateTab('portas')}
              className="flex-1 rounded-lg bg-sky-600 px-3 py-2 text-xs font-medium text-white transition-colors hover:bg-sky-500"
            >
              Ver Portas & Rede
            </button>
            <button
              type="button"
              onClick={() => onNavigateTab('scripts')}
              className="flex-1 rounded-lg border border-slate-700 bg-[#111827] px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800"
            >
              Ver Scripts Prontos
            </button>
          </div>
        </div>
      )}
    </aside>
  );
}
