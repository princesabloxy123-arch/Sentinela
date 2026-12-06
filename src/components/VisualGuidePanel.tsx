import { useState } from 'react';
import { ArrowRight, Globe, Lock, MessageSquare, ShieldCheck } from 'lucide-react';

interface VisualGuidePanelProps {
  onFocusScanner: () => void;
  onOpenTab: (tab: 'ataques' | 'portas' | 'vulnerabilidades' | 'scripts' | 'whatsapp') => void;
}

interface GuideStep {
  stepNumber: string;
  title: string;
  subtitle: string;
  imageSrc: string;
  imageAlt: string;
  bullets: string[];
  actionLabel: string;
  actionType: 'scanner' | 'portas' | 'ataques' | 'scripts' | 'whatsapp';
}

const GUIDE_STEPS: GuideStep[] = [
  {
    stepNumber: '01',
    title: 'Coloque o Link do Site, App ou Celular dentro do Globo',
    subtitle: 'Identificação de IP, País de Hospedagem e Protocolo',
    imageSrc: '/src/assets/images/passo_uno_entrada_link_1796510234769.jpg',
    imageAlt: 'Ilustração técnica mostrando link web e smartphone passando por túnel de verificação até o servidor',
    bullets: [
      'Digite a URL do seu site ou API na barra localizada na base do Globo 3D acima, ou selecione a opção Celular.',
      'O sistema consulta o DNS real, descobre o endereço IP público, o provedor de nuvem e o país onde seu servidor está hospedado.',
      'Também testa o certificado SSL/TLS e mede o tempo de resposta HTTP/HTTPS em tempo real.',
    ],
    actionLabel: 'Inserir Link no Globo',
    actionType: 'scanner',
  },
  {
    stepNumber: '02',
    title: 'Varredura de Portas TCP Abertas e Cabeçalhos',
    subtitle: 'Descubra por onde um invasor pode tentar entrar',
    imageSrc: '/src/assets/images/passo_dois_portas_tcp_1796510234754.jpg',
    imageAlt: 'Ilustração técnica de firewall de servidor mostrando portas numeradas fechadas contra ataques e porta HTTPS protegida',
    bullets: [
      'Testa 13 portas críticas (como 21 FTP, 22 SSH, 80 HTTP, 443 HTTPS, 3306 MySQL, 5432 PostgreSQL e 6379 Redis).',
      'Explica em português simples por que cada porta encontrada aberta existe e qual método um invasor usa para explorá-la.',
      'Audita cabeçalhos de proteção como CSP, HSTS e X-Frame-Options para bloquear roubo de sessão e scripts maliciosos.',
    ],
    actionLabel: 'Ver Portas e Rede',
    actionType: 'portas',
  },
  {
    stepNumber: '03',
    title: 'Globo 3D com Linhas de Ataque por País',
    subtitle: 'Visualização geográfica de vetores e origens',
    imageSrc: '/src/assets/images/passo_tres_globo_rotas_1796510234480.jpg',
    imageAlt: 'Globo 3D em ardósia escura com linhas curvas conectando países de origem ao servidor monitorado',
    bullets: [
      'As linhas curvas no globo 3D ligam os países de origem dos principais vetores de ataque até a localização real do seu servidor.',
      'Clique em qualquer linha no globo 3D ou na lista ao lado para girar a câmera e ler a explicação completa do ataque.',
      'Você vê o protocolo usado (HTTPS, TCP ou TLS), a porta alvo e o passo a passo exato de como bloquear aquela ameaça.',
    ],
    actionLabel: 'Explorar Vetores de Ataque',
    actionType: 'ataques',
  },
  {
    stepNumber: '04',
    title: 'Scripts de Segurança Prontos e Alertas no WhatsApp',
    subtitle: 'Correção imediata no código e aviso no seu celular',
    imageSrc: '/src/assets/images/passo_quatro_scripts_zap_1796510234553.jpg',
    imageAlt: 'Blocos modulares de código de segurança protegendo um smartphone com escudo verde de notificação',
    bullets: [
      'Escolha a tecnologia do seu projeto (Node.js/Express, Nginx, Apache, Firewall UFW, Frontend CSP ou Android/iOS).',
      'A plataforma gera automaticamente os scripts completos que estão faltando no seu código, prontos para copiar ou baixar.',
      'Cadastre seu número de WhatsApp para registrar alertas formatados sempre que houver risco Alto ou Crítico e abrir no app com 1 clique.',
    ],
    actionLabel: 'Ir para Scripts Prontos',
    actionType: 'scripts',
  },
];

function StepIllustration({ src, alt, step }: { src: string; alt: string; step: string }) {
  const [failed, setFailed] = useState(false);

  if (failed) {
    return (
      <div className="flex aspect-video w-full flex-col items-center justify-center rounded-lg border border-slate-800 bg-[#070A10] p-6 text-center">
        {step === '01' ? (
          <Lock className="h-8 w-8 text-sky-400" />
        ) : step === '02' ? (
          <ShieldCheck className="h-8 w-8 text-emerald-400" />
        ) : step === '03' ? (
          <Globe className="h-8 w-8 text-sky-400" />
        ) : (
          <MessageSquare className="h-8 w-8 text-emerald-400" />
        )}
        <p className="mt-2 font-mono text-xs text-slate-400">Diagrama Passo {step}</p>
      </div>
    );
  }

  return (
    <div className="relative aspect-video w-full overflow-hidden rounded-lg border border-slate-800 bg-[#070A10]">
      <img
        src={src}
        alt={alt}
        referrerPolicy="no-referrer"
        onError={() => setFailed(true)}
        className="h-full w-full object-cover"
      />
      <div className="pointer-events-none absolute inset-x-0 bottom-0 h-12 bg-gradient-to-t from-[#070A10]/80 to-transparent" />
    </div>
  );
}

export function VisualGuidePanel({ onFocusScanner, onOpenTab }: VisualGuidePanelProps) {
  const handleAction = (type: GuideStep['actionType']) => {
    if (type === 'scanner') {
      onFocusScanner();
      return;
    }
    onOpenTab(type);
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-800 pb-4">
        <h3 className="font-display text-lg font-semibold text-slate-100">
          Guia Visual Passo a Passo — Como Usar a Plataforma
        </h3>
        <p className="mt-1 text-sm text-slate-400">
          Entenda por imagem cada etapa do monitoramento: desde colocar o link ou celular dentro do globo até aplicar os scripts de proteção no seu código.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {GUIDE_STEPS.map((item) => (
          <article
            key={item.stepNumber}
            className="flex flex-col justify-between rounded-xl border border-slate-800 bg-[#0B0F17] p-5"
          >
            <div>
              <StepIllustration src={item.imageSrc} alt={item.imageAlt} step={item.stepNumber} />

              <div className="mt-4">
                <div className="flex items-center gap-2 text-xs text-sky-400">
                  <span className="font-mono font-semibold">Passo {item.stepNumber}</span>
                  <span aria-hidden="true">·</span>
                  <span className="text-slate-400">{item.subtitle}</span>
                </div>
                <h4 className="mt-1 font-display text-base font-semibold text-slate-100">
                  {item.title}
                </h4>
              </div>

              <ul className="mt-3 space-y-2 text-xs leading-relaxed text-slate-300">
                {item.bullets.map((bullet, idx) => (
                  <li key={idx} className="flex gap-2">
                    <span className="font-mono text-sky-400">{idx + 1}.</span>
                    <span>{bullet}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="mt-5 border-t border-slate-800/80 pt-3.5">
              <button
                type="button"
                onClick={() => handleAction(item.actionType)}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-400 transition-colors hover:text-sky-300"
              >
                <span>{item.actionLabel}</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </article>
        ))}
      </div>
    </div>
  );
}
