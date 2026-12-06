import { useState } from 'react';
import { Check, Code2, Copy, Download, RefreshCw } from 'lucide-react';
import type { NetworkTelemetry, SecurityScript, StackOption } from '../types/security';

interface ScriptsPanelProps {
  scripts: SecurityScript[];
  selectedStack: StackOption;
  telemetry?: NetworkTelemetry;
  onGenerateForStack: (stack: StackOption) => Promise<void>;
  isGenerating: boolean;
  error?: string;
}

const STACK_OPTIONS: Array<{ id: StackOption; label: string }> = [
  { id: 'nodejs_express', label: 'Node.js / Express' },
  { id: 'nginx', label: 'Nginx' },
  { id: 'apache', label: 'Apache (.htaccess)' },
  { id: 'firewall_ufw', label: 'Firewall UFW (Linux)' },
  { id: 'frontend_csp', label: 'Frontend HTML / CSP' },
  { id: 'android_mobile', label: 'App Android / iOS (Código)' },
  { id: 'android_adb_termux', label: 'Android Próprio (ADB / Termux)' },
];

export function ScriptsPanel({
  scripts,
  selectedStack,
  telemetry,
  onGenerateForStack,
  isGenerating,
  error,
}: ScriptsPanelProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = async (script: SecurityScript) => {
    try {
      await navigator.clipboard.writeText(script.code);
      setCopiedId(script.id);
      setTimeout(() => setCopiedId((prev) => (prev === script.id ? null : prev)), 2000);
    } catch {
      // Fallback ignored if clipboard blocked
    }
  };

  const handleDownload = (script: SecurityScript) => {
    const blob = new Blob([script.code], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = script.filename || 'seguranca.txt';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 border-b border-slate-800 pb-5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h3 className="font-display text-lg font-semibold text-slate-100">
            Scripts de Segurança Prontos para Inserir no Projeto
          </h3>
          <p className="mt-1 text-sm text-slate-400">
            Selecione a tecnologia do seu site ou aplicativo para gerar os trechos exatos que estão faltando na sua defesa.
          </p>
        </div>

        <button
          type="button"
          disabled={!telemetry || isGenerating}
          onClick={() => onGenerateForStack(selectedStack)}
          className="inline-flex shrink-0 items-center gap-2 rounded-lg bg-sky-600 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50 whitespace-nowrap"
        >
          <RefreshCw className={`h-4 w-4 ${isGenerating ? 'animate-spin' : ''}`} />
          <span>{isGenerating ? 'Gerando scripts...' : 'Gerar Scripts para esta Stack'}</span>
        </button>
      </div>

      {/* Stack Segmented Selector */}
      <div className="flex flex-wrap items-center gap-1.5 rounded-lg border border-slate-800 bg-[#0B0F17] p-1.5">
        {STACK_OPTIONS.map((opt) => {
          const active = opt.id === selectedStack;
          return (
            <button
              key={opt.id}
              type="button"
              disabled={isGenerating}
              onClick={() => onGenerateForStack(opt.id)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                active
                  ? 'bg-sky-600 text-white'
                  : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
              }`}
            >
              {opt.label}
            </button>
          );
        })}
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-950/30 px-4 py-3 text-sm text-red-200">
          {error}
        </div>
      )}

      {!telemetry ? (
        <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-8 text-center">
          <Code2 className="mx-auto h-7 w-7 text-slate-500" />
          <p className="mt-3 text-sm font-medium text-slate-200">
            Nenhum alvo escaneado ainda
          </p>
          <p className="mt-1 text-sm text-slate-400">
            Informe o link do seu site ou aplicativo acima para detectar o que falta e gerar os scripts prontos.
          </p>
        </div>
      ) : scripts.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-8 text-center">
          <p className="text-sm text-slate-300">
            Clique em &ldquo;Gerar Scripts para esta Stack&rdquo; para criar os arquivos de proteção personalizados para{' '}
            <span className="font-mono text-slate-100">{telemetry.hostname}</span>.
          </p>
        </div>
      ) : (
        <div className="divide-y divide-slate-800/80 rounded-xl border border-slate-800 bg-[#0B0F17]">
          {scripts.map((script) => {
            const isCopied = copiedId === script.id;
            return (
              <div key={script.id} className="p-5">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                  <div>
                    <h4 className="font-display text-base font-semibold text-slate-100">
                      {script.title}
                    </h4>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-400">
                      <span className="font-mono text-sky-400">{script.filename}</span>
                      <span aria-hidden="true">·</span>
                      <span>{script.stack}</span>
                      <span aria-hidden="true">·</span>
                      <span>{script.language}</span>
                    </div>
                    <p className="mt-2 text-sm leading-relaxed text-slate-300">
                      {script.description}
                    </p>
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleCopy(script)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800 whitespace-nowrap"
                    >
                      {isCopied ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-emerald-400" />
                          <span>Copiado</span>
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" />
                          <span>Copiar Script</span>
                        </>
                      )}
                    </button>

                    <button
                      type="button"
                      onClick={() => handleDownload(script)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800 whitespace-nowrap"
                    >
                      <Download className="h-3.5 w-3.5" />
                      <span>Baixar</span>
                    </button>
                  </div>
                </div>

                <pre className="mt-4 overflow-x-auto rounded-lg border border-slate-800/90 bg-[#070A10] p-4 font-mono text-xs leading-relaxed text-slate-200">
                  <code>{script.code}</code>
                </pre>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
