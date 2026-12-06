import { AlertTriangle, CheckCircle2, Download, Lock, ShieldAlert, ShieldCheck } from 'lucide-react';
import type {
  MonitoredTarget,
  SeverityLevel,
} from '../types/security';

interface PortsAndVulnsPanelProps {
  target?: MonitoredTarget;
  mode: 'ports' | 'vulnerabilities';
}

function SeverityLabel({ severity }: { severity: SeverityLevel }) {
  const styles: Record<SeverityLevel, { text: string; label: string }> = {
    critica: { text: 'text-red-400', label: 'Crítica' },
    alta: { text: 'text-amber-400', label: 'Alta' },
    media: { text: 'text-sky-400', label: 'Média' },
    baixa: { text: 'text-emerald-400', label: 'Baixa' },
  };
  const item = styles[severity] ?? styles.media;
  return <span className={`font-medium ${item.text}`}>{item.label}</span>;
}

export function PortsAndVulnsPanel({ target, mode }: PortsAndVulnsPanelProps) {
  if (!target || !target.telemetry) {
    return (
      <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-8 text-center">
        <p className="text-sm font-medium text-slate-200">
          Nenhum resultado disponível ainda
        </p>
        <p className="mt-1 text-sm text-slate-400">
          Insira a URL do seu site ou aplicativo na barra superior para inspecionar portas TCP, HTTPS, servidor de hospedagem e vulnerabilidades.
        </p>
      </div>
    );
  }

  const { telemetry, analysis } = target;
  const openPorts = telemetry.ports.filter((p) => p.status === 'open');
  const closedPorts = telemetry.ports.filter((p) => p.status === 'closed');

  const handleDownloadReport = () => {
    const lines = [
      `RELATÓRIO DE SEGURANÇA - SENTINELAWEB`,
      `Alvo: ${target.name} (${telemetry.normalizedUrl})`,
      `Data da varredura: ${new Date(telemetry.scannedAt).toLocaleString('pt-BR')}`,
      `IP(s): ${telemetry.ipAddresses.join(', ')}`,
      `País / Cidade: ${telemetry.geo.country} (${telemetry.geo.countryCode}) - ${telemetry.geo.city}`,
      `Provedor de Hospedagem: ${telemetry.geo.isp} ${telemetry.geo.asn}`,
      `Protocolo: ${telemetry.protocolUsed} | Status HTTP: ${telemetry.httpStatus ?? 'N/A'}`,
      `TLS/SSL: ${telemetry.tls.enabled ? `${telemetry.tls.protocol} (Válido até ${telemetry.tls.validTo ?? 'N/A'})` : 'Não habilitado'}`,
      ``,
      `RESUMO EXECUTIVO:`,
      analysis?.summary ?? 'Análise indisponível.',
      ``,
      `PORTAS TCP ABERTAS (${openPorts.length}):`,
      ...openPorts.map((p) => `- Porta ${p.port} (${p.service}) [${p.riskLevel}]`),
      ``,
      `VULNERABILIDADES E MITIGAÇÕES:`,
      ...(analysis?.vulnerabilities ?? []).map(
        (v, idx) => `${idx + 1}. [${v.severity.toUpperCase()}] ${v.title}\n   Descrição: ${v.description}\n   Mitigação: ${v.recommendation}`,
      ),
    ];

    const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `relatorio-${telemetry.hostname}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  if (mode === 'ports') {
    return (
      <div className="space-y-6">
        {/* Hosting & TLS Summary Grid */}
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
          <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-4">
            <p className="text-xs text-slate-400">Onde Está Hospedado</p>
            <p className="mt-1 font-display text-base font-semibold text-slate-100">
              {telemetry.geo.country} ({telemetry.geo.countryCode})
            </p>
            <p className="mt-1 font-mono text-xs text-slate-400">
              {telemetry.geo.ip} · {telemetry.geo.isp}
            </p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-4">
            <p className="text-xs text-slate-400">Criptografia TLS / HTTPS</p>
            <p className="mt-1 font-display text-base font-semibold text-slate-100">
              {telemetry.tls.enabled ? `${telemetry.tls.protocol ?? 'TLS Ativo'}` : 'Sem HTTPS / TLS'}
            </p>
            <p className="mt-1 text-xs text-slate-400">
              {telemetry.tls.enabled
                ? `${telemetry.tls.issuer ?? 'Certificado detectado'} · ${
                    telemetry.tls.daysRemaining !== undefined
                      ? `${telemetry.tls.daysRemaining} dias restantes`
                      : 'Ativo'
                  }`
                : 'Dados trafegam sem criptografia na rede.'}
            </p>
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-4">
            <p className="text-xs text-slate-400">Assinatura de Servidor</p>
            <p className="mt-1 font-display text-base font-semibold text-slate-100">
              {telemetry.serverBanner || 'Oculto (Bom sinal)'}
            </p>
            <p className="mt-1 font-mono text-xs text-slate-400">
              X-Powered-By: {telemetry.poweredByBanner || 'Não exposto'}
            </p>
          </div>
        </div>

        {/* Open Port Explanations from Gemini */}
        <div>
          <h3 className="font-display text-base font-semibold text-slate-100">
            Explicação das Portas Abertas e Como um Hacker Pode Invadir
          </h3>
          <p className="mt-1 text-sm text-slate-400">
            Portas abertas são entradas de rede aceitando conexões TCP/HTTP. Veja por que estão abertas e como protegê-las.
          </p>

          {analysis?.openPortExplanations && analysis.openPortExplanations.length > 0 ? (
            <div className="mt-4 divide-y divide-slate-800 rounded-xl border border-slate-800 bg-[#0B0F17]">
              {analysis.openPortExplanations.map((exp) => (
                <div key={exp.port} className="p-5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-3">
                      <span className="font-mono text-sm font-semibold text-sky-400">
                        Porta {exp.port}
                      </span>
                      <span className="text-sm font-medium text-slate-100">{exp.service}</span>
                    </div>
                    <div className="text-xs">
                      Risco: <SeverityLabel severity={exp.riskLevel} />
                    </div>
                  </div>

                  <div className="mt-3 grid grid-cols-1 gap-4 text-xs leading-relaxed md:grid-cols-3">
                    <div>
                      <p className="font-semibold text-slate-200">Por que está aberta</p>
                      <p className="mt-1 text-slate-400">{exp.whyOpen}</p>
                    </div>
                    <div>
                      <p className="font-semibold text-amber-300">Como o hacker tenta invadir</p>
                      <p className="mt-1 text-slate-400">{exp.hackerMethod}</p>
                    </div>
                    <div>
                      <p className="font-semibold text-emerald-300">O que fazer para proteger</p>
                      <p className="mt-1 text-slate-400">{exp.howToProtect}</p>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="mt-3 rounded-lg border border-slate-800 bg-[#0B0F17] p-4 text-sm text-slate-400">
              Nenhuma explicação adicional gerada para portas no momento.
            </p>
          )}
        </div>

        {/* Full TCP Port Table + HTTP Headers Table */}
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="overflow-hidden rounded-xl border border-slate-800 bg-[#0B0F17]">
            <div className="border-b border-slate-800 px-4 py-3">
              <h4 className="text-sm font-semibold text-slate-100">
                Varredura Real de Portas TCP ({openPorts.length} abertas · {closedPorts.length} fechadas)
              </h4>
            </div>
            <div className="max-h-[340px] overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5 font-medium">Porta</th>
                    <th className="px-4 py-2.5 font-medium">Serviço</th>
                    <th className="px-4 py-2.5 text-right font-medium">Estado</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {telemetry.ports.map((p) => (
                    <tr key={p.port} className="hover:bg-slate-900/50">
                      <td className="px-4 py-2.5 font-mono text-slate-200">{p.port}</td>
                      <td className="px-4 py-2.5 text-slate-300">{p.service}</td>
                      <td className="px-4 py-2.5 text-right font-medium">
                        {p.status === 'open' ? (
                          <span className="text-amber-400">Aberta</span>
                        ) : (
                          <span className="text-slate-500">Fechada</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="overflow-hidden rounded-xl border border-slate-800 bg-[#0B0F17]">
            <div className="border-b border-slate-800 px-4 py-3">
              <h4 className="text-sm font-semibold text-slate-100">
                Cabeçalhos de Proteção HTTP/HTTPS
              </h4>
            </div>
            <div className="max-h-[340px] divide-y divide-slate-800/70 overflow-y-auto">
              {telemetry.headers.map((h) => (
                <div key={h.name} className="flex items-start justify-between gap-3 px-4 py-3 text-xs">
                  <div>
                    <p className="font-mono font-medium text-slate-200">{h.name}</p>
                    <p className="mt-0.5 text-slate-400">{h.purpose}</p>
                  </div>
                  <span
                    className={`shrink-0 font-medium ${
                      h.present ? 'text-emerald-400' : 'text-red-400'
                    }`}
                  >
                    {h.present ? 'Presente' : 'Ausente'}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    );
  }

  // mode === 'vulnerabilities'
  const vulns = analysis?.vulnerabilities ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 border-b border-slate-800 pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h3 className="font-display text-lg font-semibold text-slate-100">
            Relatório de Vulnerabilidades & Mitigações em Tempo Real
          </h3>
          <p className="mt-1 text-sm text-slate-400">
            Diagnóstico gerado a partir da resposta HTTP, portas TCP abertas e configuração TLS de{' '}
            <span className="font-mono text-slate-200">{telemetry.hostname}</span>.
          </p>
        </div>
        <button
          type="button"
          onClick={handleDownloadReport}
          className="inline-flex shrink-0 items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800 whitespace-nowrap"
        >
          <Download className="h-4 w-4" />
          <span>Exportar Relatório (.txt)</span>
        </button>
      </div>

      {analysis && (
        <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-5">
          <div className="flex items-center gap-2.5 text-sm font-semibold text-slate-100">
            {analysis.riskScoreLabel === 'Seguro' ? (
              <ShieldCheck className="h-5 w-5 text-emerald-400" />
            ) : (
              <ShieldAlert className="h-5 w-5 text-amber-400" />
            )}
            <span>Classificação Geral: {analysis.riskScoreLabel}</span>
          </div>
          <p className="mt-2 text-sm leading-relaxed text-slate-300">{analysis.summary}</p>
        </div>
      )}

      {vulns.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-6 text-center text-sm text-slate-400">
          {target.analysisError
            ? target.analysisError
            : 'Nenhuma vulnerabilidade listada nesta varredura.'}
        </div>
      ) : (
        <div className="divide-y divide-slate-800 rounded-xl border border-slate-800 bg-[#0B0F17]">
          {vulns.map((vuln) => (
            <div key={vuln.id} className="p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  {vuln.severity === 'baixa' ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                  ) : vuln.severity === 'critica' ? (
                    <AlertTriangle className="h-4 w-4 shrink-0 text-red-400" />
                  ) : (
                    <Lock className="h-4 w-4 shrink-0 text-amber-400" />
                  )}
                  <h4 className="font-display text-sm font-semibold text-slate-100">
                    {vuln.title}
                  </h4>
                </div>
                <div className="flex items-center gap-2 text-xs text-slate-400">
                  <span>{vuln.category}</span>
                  <span aria-hidden="true">·</span>
                  <SeverityLabel severity={vuln.severity} />
                </div>
              </div>

              <p className="mt-2.5 text-sm leading-relaxed text-slate-300">{vuln.description}</p>

              <div className="mt-3 rounded-lg border border-slate-800/80 bg-[#111827] px-3.5 py-2.5 text-xs leading-relaxed text-slate-200">
                <strong className="text-sky-400">Recomendação de mitigação:</strong> {vuln.recommendation}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
