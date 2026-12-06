import { useEffect, useRef, useState } from 'react';
import {
  ArrowLeft,
  BookOpen,
  Check,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Code2,
  Copy,
  Cpu,
  Download,
  Film,
  FolderTree,
  Image as ImageIcon,
  KeyRound,
  Lock,
  LogOut,
  MessageSquare,
  Network,
  NotebookPen,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Terminal,
  X,
} from 'lucide-react';
import {
  ALL_PORTS_GUIDE,
  AUDIT_AND_DEFENSE_TOOLS,
  HOSTING_PROGRAMS,
  TCP_IP_LAYERS,
  TERMINAL_COMMANDS_GUIDE,
  TERMINAL_VIDEO_LESSONS,
  TERMINAL_VISUAL_GALLERY,
  type CommandCategory,
  type TerminalVisualItem,
} from '../data/academyContent';
import type { MonitoredTarget, NetworkTelemetry } from '../types/security';
import { VisualGuidePanel } from './VisualGuidePanel';
import { VisitorNetAuditPanel } from './VisitorNetAuditPanel';
import { FirebaseDeployPanel } from './FirebaseDeployPanel';

type AcademyModuleId =
  | 'operacao'
  | 'visitantes_net'
  | 'guia'
  | 'tcp_http'
  | 'portas'
  | 'ataques_roubo'
  | 'root_permissoes'
  | 'hospedagem_codigos'
  | 'celular_trojan'
  | 'ferramentas_hacker'
  | 'laboratorio'
  | 'caderno'
  | 'firebase_github';

interface TerminalHistoryEntry {
  id: string;
  env: 'linux' | 'android' | 'mac';
  cwd: string;
  command: string;
  output: string;
  explanation?: string;
}

interface ValidationCheck {
  label: string;
  passed: boolean;
  tip: string;
}

interface RemediationPayload {
  ok: boolean;
  action: 'audit' | 'close' | 'connect_device';
  targetKind: 'site' | 'device' | 'phone';
  targetLabel: string;
  telemetry?: NetworkTelemetry;
  deviceEntry?: {
    pairCode: string;
    deviceName: string;
    detectedIp: string;
    hardened?: boolean;
  };
  closedItems: string[];
  findings: string[];
  commandsToRun: string[];
  scriptFilename: string;
  scriptContent: string;
  whatsappLink?: string;
  terminalOutput: string;
  explanation: string;
}

export interface AdminAcademyPanelProps {
  monitoredTargets?: MonitoredTarget[];
  onFocusScanner?: () => void;
  onOpenMonitoringTab?: (tab: 'ataques' | 'portas' | 'vulnerabilidades' | 'scripts' | 'whatsapp') => void;
  onConnectCurrentDevice?: () => Promise<void>;
  onTriggerLockPreview?: () => void;
  onResetTrial?: () => void;
  onSyncTargetTelemetry?: (info: {
    label: string;
    isDevice: boolean;
    devicePairCode?: string;
    telemetry: NetworkTelemetry;
  }) => void;
}

const MODULES: Array<{ id: AcademyModuleId; title: string; shortLabel: string }> = [
  {
    id: 'operacao',
    title: '0. Terminal Real de Fechamento (Site, Número & Aparelho)',
    shortLabel: '0. Fechar Brechas (Real)',
  },
  {
    id: 'visitantes_net',
    title: 'Terminal Net · Visitantes & Tela Gravada (Admin)',
    shortLabel: '0B. Visitantes & Tela (Net)',
  },
  { id: 'guia', title: 'Guia Visual Passo a Passo da Plataforma', shortLabel: 'Guia Visual da Plataforma' },
  { id: 'tcp_http', title: '1. TCP/IP, IP & Servidor HTTP/HTTPS', shortLabel: '1. TCP/IP & HTTP' },
  { id: 'portas', title: '2. Mapa Completo das Portas TCP/UDP', shortLabel: '2. Todas as Portas' },
  { id: 'ataques_roubo', title: '3. O que é Ataque & Roubo por Portas', shortLabel: '3. Ataques & Roubo' },
  { id: 'root_permissoes', title: '4. O que é Terminal Root & Privilégios', shortLabel: '4. Terminal Root' },
  { id: 'hospedagem_codigos', title: '5. Onde Ficam os Códigos & Hospedagem', shortLabel: '5. Códigos & Hospedagem' },
  { id: 'celular_trojan', title: '6. Celular, Trojan & Terminais Móveis', shortLabel: '6. Celular & Trojan' },
  { id: 'ferramentas_hacker', title: '7. Programas de Auditoria, Defesa & Operação', shortLabel: '7. Programas & Defesa' },
  { id: 'laboratorio', title: '8. Terminais, Imagens, Vídeos & Comandos', shortLabel: '8. Terminais, Vídeos & Guia' },
  { id: 'caderno', title: '9. Caderno de Aulas & Apostila (.txt)', shortLabel: '9. Caderno do Painel' },
  { id: 'firebase_github', title: '10. Preparação Firebase Hosting & GitHub', shortLabel: '10. Firebase & GitHub' },
];

const HANDSHAKE_STEPS = [
  {
    step: 'Passo 1 · SYN (Pedido de Conexão)',
    from: 'Seu Navegador / App (IP 177.12.x.x · Porta Aleatória 51432)',
    to: 'Servidor Web (IP 142.250.x.x · Porta 443)',
    desc: 'O cliente envia um pacote TCP com a flag SYN dizendo: "Olá servidor, quero abrir uma conexão segura na sua porta 443."',
  },
  {
    step: 'Passo 2 · SYN-ACK (Servidor Responde)',
    from: 'Servidor Web (Porta 443)',
    to: 'Seu Navegador / App (Porta 51432)',
    desc: 'Se a porta 443 estiver aberta e aceitando conexões, o servidor responde com SYN-ACK: "Recebi seu pedido, estou pronto! Aqui vai meu certificado TLS."',
  },
  {
    step: 'Passo 3 · ACK (Túnel Aberto)',
    from: 'Seu Navegador / App',
    to: 'Servidor Web (Porta 443)',
    desc: 'O cliente confirma com ACK. A partir deste segundo, o protocolo HTTP/HTTPS começa a enviar requisições GET / POST criptografadas.',
  },
  {
    step: 'Passo 4 · Resposta HTTP (200 OK)',
    from: 'Servidor Nginx / Node.js (/var/www/site)',
    to: 'Tela do Usuário',
    desc: 'O servidor processa a requisição, aplica os cabeçalhos de segurança (CSP, HSTS) e devolve o HTML, JSON ou imagem com código HTTP 200.',
  },
];

const STARTER_DEFENSE_CODE = `// Exemplo prático para aula: escreva ou ajuste as regras abaixo
// 1) Cabeçalhos HTTP de Defesa (Node.js / Express ou Nginx)
Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: default-src 'self'
X-Frame-Options: SAMEORIGIN
X-Content-Type-Options: nosniff

// 2) Firewall & Android
ufw deny 5555
ufw deny 23
adb usb`;

export function AdminAcademyPanel({
  monitoredTargets = [],
  onFocusScanner,
  onOpenMonitoringTab,
  onConnectCurrentDevice,
  onTriggerLockPreview,
  onResetTrial,
  onSyncTargetTelemetry,
}: AdminAcademyPanelProps) {
  // Admin Bearer token is kept strictly in React memory (never localStorage/sessionStorage)
  const [adminToken, setAdminToken] = useState<string | null>(null);
  const [statusLoading, setStatusLoading] = useState<boolean>(true);
  const [isConfigured, setIsConfigured] = useState<boolean>(true);
  const [viaEnv, setViaEnv] = useState<boolean>(false);

  const [passwordInput, setPasswordInput] = useState<string>('');
  const [authError, setAuthError] = useState<string | undefined>();
  const [isSubmittingAuth, setIsSubmittingAuth] = useState<boolean>(false);

  // Educational module & operational remediation state
  const [activeModule, setActiveModule] = useState<AcademyModuleId>('operacao');
  const [handshakeIndex, setHandshakeIndex] = useState<number>(0);
  const [portFilter, setPortFilter] = useState<string>('');

  // Operational Remediation Console (Link, Device Number, Direct Device Connection)
  const [opTargetInput, setOpTargetInput] = useState<string>(
    () => monitoredTargets[0]?.url || 'https://google.com',
  );
  const [opMode, setOpMode] = useState<'auto' | 'site' | 'device'>('auto');
  const [opDeviceOs, setOpDeviceOs] = useState<string>('Android 15');
  const [opRunning, setOpRunning] = useState<boolean>(false);
  const [opError, setOpError] = useState<string | undefined>();
  const [opResult, setOpResult] = useState<RemediationPayload | null>(null);
  const [opCopied, setOpCopied] = useState<boolean>(false);
  const [focusedVisitorSessionId, setFocusedVisitorSessionId] = useState<string | null>(null);

  // 20-minute trial lock admin configuration state
  const [trialPassConfigured, setTrialPassConfigured] = useState<boolean>(false);
  const [trialViaEnv, setTrialViaEnv] = useState<boolean>(false);
  const [trialNewPass, setTrialNewPass] = useState<string>('');
  const [trialNotice, setTrialNotice] = useState<string | undefined>();
  const [trialBusy, setTrialBusy] = useState<boolean>(false);

  // Interactive terminal state
  const liveTerminalRef = useRef<HTMLDivElement | null>(null);
  const [termEnv, setTermEnv] = useState<'linux' | 'android' | 'mac'>('linux');
  const [termCwd, setTermCwd] = useState<string>('/var/www/sentinela-web');
  const [termCmd, setTermCmd] = useState<string>('ls -la');
  const [termRunning, setTermRunning] = useState<boolean>(false);
  const [termHistory, setTermHistory] = useState<TerminalHistoryEntry[]>([
    {
      id: 'init-1',
      env: 'linux',
      cwd: '/var/www/sentinela-web',
      command: 'pwd && ls -la',
      output:
        'Bem-vindo ao Laboratório Real de Diretórios e Segurança SentinelaWeb.\nClique nos comandos de diretórios Linux (pwd, cd, ls -la, tree, cat .env, chmod 600 .env) ou digite qualquer comando abaixo.',
      explanation: 'Ambiente seguro para demonstrar acesso a pastas Linux, proteção de arquivos, firewall e Android ADB aos alunos.',
    },
  ]);

  // Terminal Visual Lightbox + Command Guide filter
  const [zoomedVisual, setZoomedVisual] = useState<TerminalVisualItem | null>(null);
  const [cmdCategoryFilter, setCmdCategoryFilter] = useState<'Todos' | CommandCategory>('Todos');
  const [cmdSearch, setCmdSearch] = useState<string>('');

  // Animated Video-Aula Terminal Player state
  const [activeVideoIndex, setActiveVideoIndex] = useState<number>(0);
  const [videoStepIndex, setVideoStepIndex] = useState<number>(0);
  const [videoPlaying, setVideoPlaying] = useState<boolean>(false);
  const [videoTypedChars, setVideoTypedChars] = useState<number>(999);
  const [videoShowOutput, setVideoShowOutput] = useState<boolean>(true);
  const [videoFastSpeed, setVideoFastSpeed] = useState<boolean>(false);

  // Code validator lab state
  const [studentCode, setStudentCode] = useState<string>(STARTER_DEFENSE_CODE);
  const [validationResult, setValidationResult] = useState<{
    score: number;
    checks: ValidationCheck[];
  } | null>(null);
  const [validatingCode, setValidatingCode] = useState<boolean>(false);

  // Teacher's Notebook ("Caderno de Aulas")
  const [teacherNotes, setTeacherNotes] = useState<string>(() => {
    try {
      return (
        localStorage.getItem('sentinela_caderno_aulas_v1') ||
        'Anotações da Aula — SentinelaWeb (Prof. Raimundo Netto MP):\n1. Mostrar aos alunos como o DNS traduz o site em IP e passa pela porta 443 (HTTPS).\n2. Demonstrar no Terminal do Laboratório o comando "ss -tulpn" e fechar a porta 5555 com "ufw deny 5555".\n3. Lembrar que servidores web nunca devem rodar como usuário root.'
      );
    } catch {
      return '';
    }
  });
  const [notesSavedNotice, setNotesSavedNotice] = useState<boolean>(false);

  const refreshAdminStatus = async () => {
    setStatusLoading(true);
    try {
      const res = await fetch('/api/admin/status');
      const data = (await res.json()) as { configured?: boolean; viaEnv?: boolean };
      setIsConfigured(Boolean(data.configured));
      setViaEnv(Boolean(data.viaEnv));
    } catch {
      setIsConfigured(false);
    } finally {
      setStatusLoading(false);
    }
  };

  useEffect(() => {
    void refreshAdminStatus();
  }, []);

  useEffect(() => {
    if (!adminToken) return;
    void fetch('/api/admin/trial-config', {
      headers: { Authorization: `Bearer ${adminToken}` },
    })
      .then((r) => (r.ok ? r.json() : null))
      .then((data: { passcodeConfigured?: boolean; viaEnv?: boolean } | null) => {
        if (data) {
          setTrialPassConfigured(Boolean(data.passcodeConfigured));
          setTrialViaEnv(Boolean(data.viaEnv));
        }
      })
      .catch(() => {});
  }, [adminToken]);

  const handleTrialAdminAction = async (
    action: 'set_passcode' | 'force_lock' | 'reset_all',
  ) => {
    if (!adminToken) return;
    setTrialBusy(true);
    setTrialNotice(undefined);
    try {
      const res = await fetch('/api/admin/trial-config', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({
          action,
          password: action === 'set_passcode' ? trialNewPass.trim() : undefined,
        }),
      });
      if (res.status === 401) {
        setAdminToken(null);
        setAuthError('Sessão administrativa expirada. Faça login novamente.');
        return;
      }
      const data = (await res.json()) as { ok?: boolean; error?: string };
      if (!res.ok || !data.ok) {
        throw new Error(data.error || 'Erro ao configurar degustação.');
      }
      if (action === 'set_passcode') {
        setTrialPassConfigured(true);
        setTrialNewPass('');
        setTrialNotice('Senha da tela de bloqueio salva com segurança no servidor.');
      } else if (action === 'force_lock') {
        setTrialNotice('Tela de bloqueio ativada.');
        if (onTriggerLockPreview) onTriggerLockPreview();
      } else if (action === 'reset_all') {
        setTrialNotice('Contagem de 20 minutos reiniciada para todas as sessões.');
        if (onResetTrial) onResetTrial();
      }
    } catch (err) {
      setTrialNotice(err instanceof Error ? err.message : 'Erro na operação.');
    } finally {
      setTrialBusy(false);
    }
  };

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!passwordInput.trim()) return;
    setIsSubmittingAuth(true);
    setAuthError(undefined);

    try {
      const endpoint = isConfigured ? '/api/admin/login' : '/api/admin/claim';
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: passwordInput.trim() }),
      });
      const data = (await res.json()) as { token?: string; viaEnv?: boolean; error?: string };
      if (!res.ok || !data.token) {
        if (res.status === 409) {
          await refreshAdminStatus();
        }
        throw new Error(data.error || 'Falha na autenticação.');
      }

      setAdminToken(data.token);
      setIsConfigured(true);
      setViaEnv(Boolean(data.viaEnv));
      setPasswordInput('');
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Erro ao autenticar.');
    } finally {
      setIsSubmittingAuth(false);
    }
  };

  const activeVideo = TERMINAL_VIDEO_LESSONS[activeVideoIndex];
  const currentVideoStep = activeVideo.steps[videoStepIndex] ?? activeVideo.steps[0];

  useEffect(() => {
    if (!videoPlaying) return;
    const targetCmd = currentVideoStep.command;
    const typeDelay = videoFastSpeed ? 45 : 75;

    if (videoTypedChars < targetCmd.length) {
      const t = setTimeout(() => {
        setVideoTypedChars((c) => c + 1);
      }, typeDelay);
      return () => clearTimeout(t);
    }

    if (!videoShowOutput) {
      const t = setTimeout(() => {
        setVideoShowOutput(true);
      }, videoFastSpeed ? 220 : 380);
      return () => clearTimeout(t);
    }

    const advanceTimer = setTimeout(() => {
      if (videoStepIndex + 1 < activeVideo.steps.length) {
        setVideoStepIndex((idx) => idx + 1);
        setVideoTypedChars(0);
        setVideoShowOutput(false);
      } else {
        setVideoPlaying(false);
      }
    }, videoFastSpeed ? 1900 : 3000);

    return () => clearTimeout(advanceTimer);
  }, [
    videoPlaying,
    videoTypedChars,
    videoShowOutput,
    videoStepIndex,
    activeVideo.steps.length,
    currentVideoStep.command,
    videoFastSpeed,
  ]);

  const selectVideoLesson = (idx: number, autoPlay = true) => {
    setActiveVideoIndex(idx);
    setVideoStepIndex(0);
    setVideoTypedChars(0);
    setVideoShowOutput(false);
    setVideoPlaying(autoPlay);
  };

  const jumpVideoStep = (nextIdx: number) => {
    const clamped = Math.max(0, Math.min(activeVideo.steps.length - 1, nextIdx));
    setVideoStepIndex(clamped);
    setVideoTypedChars(activeVideo.steps[clamped].command.length);
    setVideoShowOutput(true);
    setVideoPlaying(false);
  };

  const runTerminalCommand = async (cmdToRun?: string, scrollIntoView = false) => {
    const finalCmd = (cmdToRun ?? termCmd).trim();
    if (!finalCmd || !adminToken) return;
    if (finalCmd.toLowerCase() === 'clear') {
      setTermHistory([]);
      setTermCmd('');
      return;
    }

    if (scrollIntoView) {
      setActiveModule('laboratorio');
      setTimeout(() => {
        liveTerminalRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }, 80);
    }

    setTermRunning(true);
    try {
      const res = await fetch('/api/admin/terminal', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({ command: finalCmd, env: termEnv }),
      });

      if (res.status === 401) {
        setAdminToken(null);
        setAuthError('Sessão administrativa expirada. Faça login novamente.');
        return;
      }

      const data = (await res.json()) as {
        cwd?: string;
        output?: string;
        explanation?: string;
        remediation?: RemediationPayload;
        visitorReplaySessionId?: string;
        error?: string;
      };
      const resolvedCwd = data.cwd || termCwd;
      setTermCwd(resolvedCwd);
      setTermHistory((prev) => [
        ...prev.slice(-18),
        {
          id: `cmd-${Date.now()}`,
          env: termEnv,
          cwd: resolvedCwd,
          command: finalCmd,
          output: data.output || data.error || 'Sem saída.',
          explanation: data.explanation,
        },
      ]);
      if (data.remediation) {
        setOpResult(data.remediation);
        if (data.remediation.telemetry && onSyncTargetTelemetry) {
          onSyncTargetTelemetry({
            label: data.remediation.targetLabel,
            isDevice: data.remediation.targetKind !== 'site',
            devicePairCode: data.remediation.deviceEntry?.pairCode,
            telemetry: data.remediation.telemetry,
          });
        }
      }
      if (data.visitorReplaySessionId) {
        setFocusedVisitorSessionId(data.visitorReplaySessionId);
        setActiveModule('visitantes_net');
      }
      if (!cmdToRun) setTermCmd('');
    } catch {
      setTermHistory((prev) => [
        ...prev,
        {
          id: `err-${Date.now()}`,
          env: termEnv,
          cwd: termCwd,
          command: finalCmd,
          output: 'Erro de comunicação com o laboratório do servidor.',
        },
      ]);
    } finally {
      setTermRunning(false);
    }
  };

  const runRemediationAction = async (
    action: 'audit' | 'close' | 'connect_device',
    customTarget?: string,
  ) => {
    if (!adminToken) return;
    const targetToUse = (customTarget ?? opTargetInput).trim();
    if (!targetToUse && action !== 'connect_device') {
      setOpError('Digite o link do site, código do device (AND-...) ou número do celular.');
      return;
    }

    setOpRunning(true);
    setOpError(undefined);
    try {
      const res = await fetch('/api/admin/remediate', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({
          action,
          target: targetToUse,
          mode: opMode,
          deviceOs: opDeviceOs,
          isSecureContext: window.isSecureContext,
        }),
      });

      if (res.status === 401) {
        setAdminToken(null);
        setAuthError('Sessão administrativa expirada. Faça login novamente.');
        return;
      }

      const data = (await res.json()) as RemediationPayload & { error?: string };
      if (!res.ok || !data.ok) {
        throw new Error(data.error || 'Falha ao executar operação no alvo.');
      }

      setOpResult(data);
      if (data.telemetry && onSyncTargetTelemetry) {
        onSyncTargetTelemetry({
          label: data.targetLabel,
          isDevice: data.targetKind !== 'site',
          devicePairCode: data.deviceEntry?.pairCode,
          telemetry: data.telemetry,
        });
      }

      if (action === 'connect_device' && onConnectCurrentDevice) {
        void onConnectCurrentDevice();
      }
    } catch (err) {
      setOpError(err instanceof Error ? err.message : 'Erro ao operar fechamento no alvo.');
    } finally {
      setOpRunning(false);
    }
  };

  const handleValidateStudentCode = async () => {
    if (!adminToken || !studentCode.trim()) return;
    setValidatingCode(true);
    try {
      const res = await fetch('/api/admin/validate-script', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${adminToken}`,
        },
        body: JSON.stringify({ code: studentCode }),
      });
      if (res.status === 401) {
        setAdminToken(null);
        setAuthError('Sessão administrativa expirada. Faça login novamente.');
        return;
      }
      const data = (await res.json()) as { score: number; checks: ValidationCheck[] };
      if (res.ok && Array.isArray(data.checks)) {
        setValidationResult(data);
      }
    } finally {
      setValidatingCode(false);
    }
  };

  const filteredPorts = ALL_PORTS_GUIDE.filter(
    (p) =>
      p.port.toLowerCase().includes(portFilter.toLowerCase()) ||
      p.service.toLowerCase().includes(portFilter.toLowerCase()) ||
      p.howItWorks.toLowerCase().includes(portFilter.toLowerCase()),
  );

  const filteredCommandDocs = TERMINAL_COMMANDS_GUIDE.filter((item) => {
    const matchesCat = cmdCategoryFilter === 'Todos' || item.category === cmdCategoryFilter;
    const q = cmdSearch.trim().toLowerCase();
    const matchesQuery =
      !q ||
      item.command.toLowerCase().includes(q) ||
      item.summary.toLowerCase().includes(q) ||
      item.howItWorks.toLowerCase().includes(q) ||
      item.howItActs.toLowerCase().includes(q);
    return matchesCat && matchesQuery;
  });

  // --- Locked / Login View ---
  if (!adminToken) {
    return (
      <div className="mx-auto max-w-xl py-4">
        <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-6">
          <div className="flex items-center gap-3 border-b border-slate-800 pb-4">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-sky-500/40 bg-sky-500/10">
              <Lock className="h-5 w-5 text-sky-400" />
            </div>
            <div>
              <h3 className="font-display text-lg font-semibold text-slate-100">
                {statusLoading
                  ? 'Verificando Acesso Administrativo...'
                  : isConfigured
                  ? 'Login Administrativo · Academia & Laboratório'
                  : 'Primeiro Acesso · Definir Senha Administrativa'}
              </h3>
              <p className="text-xs text-slate-400">
                {isConfigured
                  ? 'Digite sua senha administrativa para liberar as aulas passo a passo, terminais de prática e programas de teste.'
                  : 'Nenhuma senha foi gravada ainda no servidor. Defina agora a senha de acesso administrativo do painel.'}
              </p>
            </div>
          </div>

          <form onSubmit={handleAuthSubmit} className="mt-5 space-y-4">
            <div>
              <label htmlFor="admin-password" className="block text-xs font-medium text-slate-300">
                {isConfigured ? 'Senha Administrativa' : 'Nova Senha Administrativa (mín. 6 caracteres)'}
              </label>
              <div className="relative mt-1.5">
                <KeyRound className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-500" />
                <input
                  id="admin-password"
                  type="password"
                  required
                  value={passwordInput}
                  onChange={(e) => setPasswordInput(e.target.value)}
                  placeholder={isConfigured ? 'Digite a senha de acesso' : 'Digite a senha que deseja definir'}
                  className="w-full rounded-lg border border-slate-700 bg-[#111827] py-2.5 pr-3 pl-9 text-sm text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
                />
              </div>
            </div>

            {authError && (
              <div className="rounded-lg border border-red-500/40 bg-red-950/30 px-3.5 py-2 text-xs text-red-200">
                {authError}
              </div>
            )}

            <button
              type="submit"
              disabled={statusLoading || isSubmittingAuth || !passwordInput.trim()}
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <ShieldCheck className="h-4 w-4" />
              <span>
                {isSubmittingAuth
                  ? 'Validando...'
                  : isConfigured
                  ? 'Entrar no Painel Administrativo'
                  : 'Definir Senha e Entrar no Painel'}
              </span>
            </button>

            <p className="text-[11px] leading-relaxed text-slate-500">
              {viaEnv
                ? 'Autenticação validada diretamente pela variável segura do servidor.'
                : 'Dica para uso permanente: você também pode salvar ADMIN_ACCESS_PASSCODE nas variáveis secretas do servidor.'}
            </p>
          </form>
        </div>
      </div>
    );
  }

  // --- Unlocked Admin Academy & Testing Lab ---
  return (
    <div className="space-y-6">
      {/* Admin Top Header */}
      <div className="flex flex-col gap-3 border-b border-slate-800 pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-2">
            <BookOpen className="h-5 w-5 text-sky-400" />
            <h3 className="font-display text-lg font-semibold text-slate-100">
              Painel Administrativo & Academia de Cibersegurança (Modo Professor)
            </h3>
          </div>
          <p className="mt-1 text-sm text-slate-400">
            Material didático completo passo a passo + terminais de prática e simuladores seguros para suas aulas com os alunos.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {onOpenMonitoringTab && (
            <button
              type="button"
              onClick={() => onOpenMonitoringTab('whatsapp')}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0B0F17] px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-sky-500/50 hover:text-white whitespace-nowrap"
            >
              <ArrowLeft className="h-3.5 w-3.5 text-sky-400" />
              <span>Voltar ao Monitoramento</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => setAdminToken(null)}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-slate-700 bg-[#0B0F17] px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-red-500/50 hover:text-red-300 whitespace-nowrap"
          >
            <LogOut className="h-3.5 w-3.5" />
            <span>Bloquear Painel</span>
          </button>
        </div>
      </div>

      {/* 20-Minute Trial & Lock Screen Control Strip */}
      <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-4 space-y-3">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <p className="flex items-center gap-2 text-xs font-semibold text-slate-100">
              <Lock className="h-3.5 w-3.5 text-amber-400" />
              <span>Controle da Degustação (20 min) & Tela de Bloqueio</span>
              <span
                className={`rounded px-2 py-0.5 text-[10px] font-medium ${
                  trialPassConfigured
                    ? 'bg-emerald-950/60 text-emerald-300 border border-emerald-500/30'
                    : 'bg-amber-950/50 text-amber-300 border border-amber-500/30'
                }`}
              >
                {trialViaEnv
                  ? 'Senha ativa via TRIAL_UNLOCK_PASSCODE'
                  : trialPassConfigured
                  ? 'Senha de bloqueio configurada'
                  : 'Defina a senha de desbloqueio'}
              </span>
            </p>
            <p className="mt-1 text-[11px] text-slate-400">
              Visitantes navegam por 20 minutos; ao terminar o tempo, a tela bloqueia exigindo a senha de desbloqueio configurada no servidor.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {!trialViaEnv && (
              <div className="flex items-center gap-1.5">
                <input
                  type="password"
                  value={trialNewPass}
                  onChange={(e) => setTrialNewPass(e.target.value)}
                  placeholder="Nova senha do bloqueio"
                  className="w-44 rounded-lg border border-slate-700 bg-[#111827] px-2.5 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                />
                <button
                  type="button"
                  disabled={trialBusy || trialNewPass.trim().length < 6}
                  onClick={() => void handleTrialAdminAction('set_passcode')}
                  className="rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-45"
                >
                  Salvar Senha
                </button>
              </div>
            )}

            <button
              type="button"
              disabled={trialBusy}
              onClick={() => void handleTrialAdminAction('force_lock')}
              className="rounded-lg border border-amber-500/45 bg-amber-950/30 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-950/50 disabled:opacity-50"
            >
              Testar Tela de Bloqueio Agora
            </button>

            <button
              type="button"
              disabled={trialBusy}
              onClick={() => void handleTrialAdminAction('reset_all')}
              className="rounded-lg border border-slate-700 bg-[#111827] px-3 py-1.5 text-xs text-slate-300 hover:text-white disabled:opacity-50"
            >
              Reiniciar 20 min
            </button>
          </div>
        </div>

        {trialNotice && (
          <p className="text-[11px] text-sky-300">{trialNotice}</p>
        )}
      </div>

      {/* Main Split: Left Lesson Selector + Right Interactive Content */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Left Navigation List */}
        <aside className="space-y-1.5 lg:col-span-3">
          {MODULES.map((mod) => {
            const active = mod.id === activeModule;
            return (
              <button
                key={mod.id}
                type="button"
                onClick={() => setActiveModule(mod.id)}
                className={`flex w-full items-center justify-between rounded-lg border px-3.5 py-2.5 text-left text-xs font-medium transition-colors ${
                  active
                    ? 'border-sky-500/60 bg-sky-950/40 text-sky-200'
                    : 'border-slate-800 bg-[#0B0F17] text-slate-300 hover:border-slate-700 hover:text-slate-100'
                }`}
              >
                <span>{mod.shortLabel}</span>
                {(mod.id === 'laboratorio' || mod.id === 'operacao') && (
                  <Terminal className="h-3.5 w-3.5 text-emerald-400" />
                )}
              </button>
            );
          })}
        </aside>

        {/* Right Module Viewport */}
        <div className="space-y-6 lg:col-span-9">
          {/* MODULE 0: REAL TARGET & DEVICE REMEDIATION TERMINAL */}
          {activeModule === 'operacao' && (
            <div className="space-y-5">
              <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-5 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <ShieldCheck className="h-5 w-5 text-emerald-400" />
                      <h4 className="font-display text-base font-semibold text-slate-100">
                        Terminal Real de Operação & Fechamento (Site, Número & Aparelho)
                      </h4>
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-slate-400">
                      Digite o <strong className="text-slate-200">link do site/API</strong>, um{' '}
                      <strong className="text-slate-200">número de telefone/WhatsApp</strong> ou{' '}
                      <strong className="text-slate-200">conecte seu aparelho</strong>. O servidor audita o que está vulnerável, fecha portas e bloqueios no perfil monitorado e gera o script exato de fechamento (.sh) pronto para SSH ou ADB USB.
                    </p>
                  </div>
                </div>

                {/* Quick Monitored Targets from the Globe */}
                {monitoredTargets.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5 border-y border-slate-800 py-2.5">
                    <span className="text-[11px] font-medium text-slate-400">Alvos do globo:</span>
                    {monitoredTargets.slice(0, 6).map((t) => {
                      const val = t.url.startsWith('android-device://')
                        ? t.url.replace('android-device://', '')
                        : t.url;
                      return (
                        <button
                          key={t.id}
                          type="button"
                          onClick={() => {
                            setOpTargetInput(val);
                            setOpMode(t.type === 'mobile_device' ? 'device' : 'site');
                          }}
                          className="rounded border border-slate-700 bg-[#111827] px-2.5 py-1 font-mono text-[11px] text-sky-300 hover:border-sky-500/60"
                        >
                          {t.name}
                        </button>
                      );
                    })}
                  </div>
                )}

                {/* Input Row */}
                <div className="grid grid-cols-1 gap-2.5 md:grid-cols-12">
                  <div className="md:col-span-6">
                    <label htmlFor="op-target-input" className="block text-[11px] font-medium text-slate-300">
                      Link do Site/API, Código (AND-...) ou Número do Celular
                    </label>
                    <input
                      id="op-target-input"
                      type="text"
                      value={opTargetInput}
                      onChange={(e) => setOpTargetInput(e.target.value)}
                      placeholder="Ex: https://seusite.com, 5511999999999 ou AND-XXXXX"
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111827] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
                    />
                  </div>

                  <div className="md:col-span-3">
                    <label htmlFor="op-mode-select" className="block text-[11px] font-medium text-slate-300">
                      Tipo de Alvo
                    </label>
                    <select
                      id="op-mode-select"
                      value={opMode}
                      onChange={(e) => setOpMode(e.target.value as 'auto' | 'site' | 'device')}
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111827] px-2.5 py-2 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                    >
                      <option value="auto">Automático (Site ou Número)</option>
                      <option value="site">Site / App Web</option>
                      <option value="device">Celular / Device / Número</option>
                    </select>
                  </div>

                  <div className="md:col-span-3">
                    <label htmlFor="op-os-select" className="block text-[11px] font-medium text-slate-300">
                      Sistema do Device
                    </label>
                    <select
                      id="op-os-select"
                      value={opDeviceOs}
                      onChange={(e) => setOpDeviceOs(e.target.value)}
                      className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111827] px-2.5 py-2 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                    >
                      <option value="Android 15">Android 15 / 14 / 13</option>
                      <option value="iOS 18 (iPhone)">iOS 18 / 17 (iPhone)</option>
                      <option value="macOS Sequoia">macOS (MacBook / iMac)</option>
                      <option value="Linux Servidor">Servidor Linux (Ubuntu/Debian)</option>
                    </select>
                  </div>
                </div>

                {/* Action Buttons */}
                <div className="flex flex-wrap items-center gap-2.5">
                  <button
                    type="button"
                    disabled={opRunning}
                    onClick={() => void runRemediationAction('close')}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-emerald-500 disabled:opacity-50"
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>{opRunning ? 'Operando...' : 'Fechar Vulnerabilidades Agora'}</span>
                  </button>

                  <button
                    type="button"
                    disabled={opRunning}
                    onClick={() => void runRemediationAction('audit')}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/50 bg-sky-600/20 px-3.5 py-2 text-xs font-medium text-sky-200 transition-colors hover:bg-sky-600/30 disabled:opacity-50"
                  >
                    <Search className="h-3.5 w-3.5" />
                    <span>Auditar Brechas Reais</span>
                  </button>

                  <button
                    type="button"
                    disabled={opRunning}
                    onClick={() => void runRemediationAction('connect_device', 'MEU-DEVICE')}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#111827] px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-sky-500/50 disabled:opacity-50"
                  >
                    <Smartphone className="h-3.5 w-3.5 text-sky-400" />
                    <span>Conectar e Blindar Este Aparelho</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => setActiveModule('laboratorio')}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#111827] px-3 py-2 text-xs text-emerald-300 hover:border-emerald-500/50"
                  >
                    <Terminal className="h-3.5 w-3.5" />
                    <span>Abrir Linha de Comando Livre</span>
                  </button>
                </div>

                {opError && (
                  <p className="rounded-lg border border-red-500/40 bg-red-950/40 px-3 py-2 text-xs text-red-200">
                    {opError}
                  </p>
                )}

                {opResult && (
                  <div className="space-y-4 rounded-xl border border-slate-800 bg-[#05070C] p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                      <div>
                        <p className="font-mono text-xs font-semibold text-emerald-300">
                          Alvo Operado: {opResult.targetLabel} ({opResult.targetKind.toUpperCase()})
                        </p>
                        <p className="mt-0.5 text-[11px] text-slate-400">{opResult.explanation}</p>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        {opResult.whatsappLink && (
                          <a
                            href={opResult.whatsappLink}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 rounded-lg bg-emerald-600/20 border border-emerald-500/40 px-2.5 py-1.5 text-[11px] font-medium text-emerald-300 hover:bg-emerald-600/30"
                          >
                            <MessageSquare className="h-3.5 w-3.5" />
                            <span>Enviar Fechamento no WhatsApp</span>
                          </a>
                        )}
                        <button
                          type="button"
                          onClick={async () => {
                            try {
                              await navigator.clipboard.writeText(opResult.scriptContent);
                              setOpCopied(true);
                              setTimeout(() => setOpCopied(false), 2000);
                            } catch {
                              // Clipboard ignored
                            }
                          }}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-[11px] text-slate-200 hover:bg-slate-800"
                        >
                          {opCopied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                          <span>{opCopied ? 'Copiado' : 'Copiar Script'}</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            const blob = new Blob([opResult.scriptContent], {
                              type: 'text/x-shellscript;charset=utf-8',
                            });
                            const url = URL.createObjectURL(blob);
                            const a = document.createElement('a');
                            a.href = url;
                            a.download = opResult.scriptFilename;
                            document.body.appendChild(a);
                            a.click();
                            a.remove();
                            URL.revokeObjectURL(url);
                          }}
                          className="inline-flex items-center gap-1 rounded-lg bg-sky-600 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-sky-500"
                        >
                          <Download className="h-3.5 w-3.5" />
                          <span>Baixar {opResult.scriptFilename}</span>
                        </button>
                      </div>
                    </div>

                    {/* Terminal Execution Output */}
                    <pre className="max-h-[260px] overflow-y-auto whitespace-pre-wrap rounded-lg border border-slate-800 bg-[#080B12] p-3.5 font-mono text-xs leading-relaxed text-slate-200">
                      {opResult.terminalOutput}
                    </pre>

                    {/* Generated Hardening Script Preview */}
                    <div>
                      <p className="mb-1.5 text-[11px] font-medium text-sky-300">
                        Script Completo Gerado ({opResult.scriptFilename}) para Executar no Servidor / Celular:
                      </p>
                      <pre className="max-h-[220px] overflow-y-auto whitespace-pre-wrap rounded-lg border border-slate-800 bg-[#080B12] p-3.5 font-mono text-[11px] leading-relaxed text-emerald-200">
                        {opResult.scriptContent}
                      </pre>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* MODULE 0B: VISITOR DEVICES & SCREEN REPLAY IN TERMINAL NET */}
          {activeModule === 'visitantes_net' && adminToken && (
            <VisitorNetAuditPanel
              adminToken={adminToken}
              focusedSessionId={focusedVisitorSessionId}
              onSessionExpired={() => {
                setAdminToken(null);
                setAuthError('Sessão administrativa expirada. Faça login novamente.');
              }}
              onRunTerminalCommand={(cmd) => void runTerminalCommand(cmd, true)}
            />
          )}

          {/* MODULE GUIA VISUAL (Moved into Painel Administrador) */}
          {activeModule === 'guia' && (
            <VisualGuidePanel
              onFocusScanner={() => {
                if (onFocusScanner) onFocusScanner();
              }}
              onOpenTab={(tab) => {
                if (onOpenMonitoringTab) onOpenMonitoringTab(tab);
              }}
            />
          )}

          {/* MODULE 1: TCP/IP, IP & HTTP SERVER */}
          {activeModule === 'tcp_http' && (
            <div className="space-y-6">
              <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-5">
                <h4 className="font-display text-base font-semibold text-slate-100">
                  Como Funciona o Endereço IP e o Protocolo TCP/IP (Passo a Passo)
                </h4>
                <p className="mt-2 text-sm leading-relaxed text-slate-300">
                  Pense na internet como um sistema de entregas dos Correios. O{' '}
                  <strong className="text-sky-300">Endereço IP</strong> (ex: <code className="font-mono text-sky-300">142.250.79.14</code> no IPv4 ou <code className="font-mono text-sky-300">2800:3f0:...</code> no IPv6) é o CEP + número da casa de cada servidor ou celular conectado. Já o{' '}
                  <strong className="text-sky-300">DNS</strong> é a agenda de contatos que traduz um nome fácil (<code className="font-mono">google.com</code>) para o IP numérico real.
                </p>

                <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
                  {TCP_IP_LAYERS.map((item) => (
                    <div key={item.layer} className="rounded-lg border border-slate-800 bg-[#111827] p-4">
                      <p className="text-xs font-semibold text-sky-400">{item.layer}</p>
                      <p className="mt-0.5 font-mono text-xs text-slate-200">{item.protocols}</p>
                      <p className="mt-2 text-xs leading-relaxed text-slate-300">{item.role}</p>
                      <p className="mt-2 font-mono text-[11px] text-emerald-300">{item.example}</p>
                    </div>
                  ))}
                </div>
              </div>

              {/* Interactive TCP 3-Way Handshake + HTTP Server Flow */}
              <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h4 className="font-display text-base font-semibold text-slate-100">
                      Simulador Didático: Handshake TCP + Servidor HTTP/HTTPS
                    </h4>
                    <p className="text-xs text-slate-400">
                      Clique para avançar passo a passo e mostrar aos alunos como o navegador conversa com o servidor web.
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setHandshakeIndex((i) => (i + 1) % HANDSHAKE_STEPS.length)}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500"
                    >
                      <Play className="h-3.5 w-3.5" />
                      <span>Próximo Passo ({handshakeIndex + 1}/{HANDSHAKE_STEPS.length})</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setHandshakeIndex(0)}
                      className="rounded-lg border border-slate-700 bg-slate-900 p-1.5 text-slate-300 hover:bg-slate-800"
                      title="Reiniciar"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                <div className="mt-4 rounded-lg border border-sky-500/40 bg-[#111827] p-4">
                  <p className="text-xs font-semibold text-sky-300">{HANDSHAKE_STEPS[handshakeIndex].step}</p>
                  <div className="mt-3 grid grid-cols-1 items-center gap-3 text-xs sm:grid-cols-3">
                    <div className="rounded border border-slate-800 bg-[#0B0F17] p-2.5">
                      <span className="text-[10px] text-slate-400">ORIGEM</span>
                      <p className="mt-0.5 font-mono text-slate-200">{HANDSHAKE_STEPS[handshakeIndex].from}</p>
                    </div>
                    <div className="text-center font-mono text-sky-400">────────▶</div>
                    <div className="rounded border border-slate-800 bg-[#0B0F17] p-2.5">
                      <span className="text-[10px] text-slate-400">DESTINO</span>
                      <p className="mt-0.5 font-mono text-slate-200">{HANDSHAKE_STEPS[handshakeIndex].to}</p>
                    </div>
                  </div>
                  <p className="mt-3 text-xs leading-relaxed text-slate-300">
                    {HANDSHAKE_STEPS[handshakeIndex].desc}
                  </p>
                </div>

                <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
                  <div className="rounded-lg border border-slate-800 bg-[#111827] p-3">
                    <p className="font-semibold text-slate-100">IP Público vs IP Privado</p>
                    <p className="mt-1 text-slate-400">
                      <code className="text-sky-300">192.168.x.x / 10.x.x.x</code> existem só dentro da sua casa/Wi-Fi. O{' '}
                      <strong className="text-slate-200">IP Público</strong> é o endereço visível na internet.
                    </p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-[#111827] p-3">
                    <p className="font-semibold text-slate-100">Como Funciona o Servidor HTTP</p>
                    <p className="mt-1 text-slate-400">
                      O programa servidor (Nginx/Node) fica escutando uma porta (80/443), lê o pedido (<code className="text-sky-300">GET /</code>) e devolve um código (<code className="text-emerald-300">200 OK</code>, <code className="text-amber-300">403 Proibido</code>, <code className="text-red-300">404 Não Achado</code>).
                    </p>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-[#111827] p-3">
                    <p className="font-semibold text-slate-100">Por que HTTPS (TLS) é Obrigatório</p>
                    <p className="mt-1 text-slate-400">
                      No HTTP puro (porta 80), senhas trafegam visíveis. No HTTPS (443), tudo vai embaralhado por chaves criptográficas.
                    </p>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* MODULE 2: ALL PORTS GUIDE */}
          {activeModule === 'portas' && (
            <div className="space-y-4 rounded-xl border border-slate-800 bg-[#0B0F17] p-5">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <h4 className="font-display text-base font-semibold text-slate-100">
                    Todas as Portas TCP/UDP e Como Elas Funcionam
                  </h4>
                  <p className="text-xs text-slate-400">
                    Um computador tem 65.535 portas numeradas. Se o IP é o endereço do prédio, cada porta é o apartamento de um programa diferente.
                  </p>
                </div>
                <input
                  type="text"
                  value={portFilter}
                  onChange={(e) => setPortFilter(e.target.value)}
                  placeholder="Filtrar porta ou serviço (ex: 5555, SSH)"
                  className="rounded-lg border border-slate-700 bg-[#111827] px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                />
              </div>

              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                {filteredPorts.map((item) => (
                  <div key={item.port} className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-sm font-bold text-sky-400">Porta {item.port}</span>
                      <span className="font-mono text-[11px] text-slate-400">{item.protocol}</span>
                    </div>
                    <p className="text-xs font-semibold text-slate-100">{item.service}</p>
                    <p className="text-xs text-slate-300">
                      <strong className="text-slate-200">Como funciona:</strong> {item.howItWorks}
                    </p>
                    <p className="text-xs text-amber-200/90">
                      <strong className="text-amber-300">Risco de ataque:</strong> {item.attackRisk}
                    </p>
                    <p className="text-xs text-emerald-200/90">
                      <strong className="text-emerald-400">Como blindar:</strong> {item.howToDefend}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* MODULE 3: WHAT IS AN ATTACK & DATA THEFT VIA PORTS */}
          {activeModule === 'ataques_roubo' && (
            <div className="space-y-4 rounded-xl border border-slate-800 bg-[#0B0F17] p-5">
              <h4 className="font-display text-base font-semibold text-slate-100">
                O que Significa um Ataque Hacker e Como Conseguem Roubar Informações Pelas Portas
              </h4>
              <p className="text-sm leading-relaxed text-slate-300">
                Um ataque cibernético acontece quando alguém aproveita uma{' '}
                <strong className="text-slate-100">porta de rede aberta sem necessidade</strong>, uma{' '}
                <strong className="text-slate-100">senha fraca</strong> ou uma{' '}
                <strong className="text-slate-100">falha no código do programa</strong> para ler, alterar ou sequestrar dados sem autorização.
              </p>

              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-1.5 text-xs">
                  <p className="font-semibold text-sky-400">Etapa 1 · Varredura Automática (Port Scan)</p>
                  <p className="text-slate-300">
                    Robôs varrem milhões de IPs procurando portas respondendo: 22 (SSH), 3306 (MySQL), 6379 (Redis), 5555 (ADB Android) ou 3389 (RDP).
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-1.5 text-xs">
                  <p className="font-semibold text-amber-400">Etapa 2 · Identificação de Serviço (Banner)</p>
                  <p className="text-slate-300">
                    Se o servidor responde <code className="text-amber-300">Server: Apache/2.4.x</code> ou expõe banco sem senha, o atacante sabe exatamente qual falha testar.
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-1.5 text-xs">
                  <p className="font-semibold text-red-400">Etapa 3 · Como Roubam Informações</p>
                  <p className="text-slate-300">
                    1) Conectam direto na porta de banco exposta (3306/5432) e copiam tabelas; 2) Injetam SQL em formulários na porta 443; 3) Capturam senhas em Wi-Fi na porta 80/21 sem TLS; 4) Instalam código via porta 5555 ADB.
                  </p>
                </div>
                <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-1.5 text-xs">
                  <p className="font-semibold text-emerald-400">Etapa 4 · Como Impedir 99% das Invasões</p>
                  <p className="text-slate-300">
                    Deixe abertas apenas as portas 80/443 (e 22 com chave SSH + IP restrito). Use firewall UFW, HTTPS obrigatório, validações de entrada no código e senhas com hash <code className="text-emerald-300">scrypt/bcrypt</code>.
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* MODULE 4: ROOT & TERMINAL ROOT */}
          {activeModule === 'root_permissoes' && (
            <div className="space-y-4 rounded-xl border border-slate-800 bg-[#0B0F17] p-5">
              <h4 className="font-display text-base font-semibold text-slate-100">
                O que Significa &ldquo;root&rdquo; e Terminal Root (Linux, Servidor e Android)
              </h4>
              <p className="text-sm leading-relaxed text-slate-300">
                No Linux e no Android (que é baseado no kernel Linux), <strong className="text-sky-300">root</strong> (identificador numérico{' '}
                <code className="font-mono text-sky-300">UID 0</code>) é o superusuário com poder absoluto: pode ler qualquer arquivo, apagar o sistema inteiro, abrir qualquer porta abaixo da 1024 e espionar outros aplicativos.
              </p>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div className="rounded-lg border border-red-500/30 bg-[#111827] p-4 space-y-2 text-xs">
                  <div className="flex items-center gap-2 font-semibold text-red-300">
                    <ShieldAlert className="h-4 w-4" />
                    <span>Perigo de Rodar App/Site como Terminal Root</span>
                  </div>
                  <p className="text-slate-300">
                    Se você inicia um site Node.js ou PHP como <code className="font-mono">root</code> e alguém acha uma falha no código, o invasor herda poder total sobre o servidor inteiro, podendo roubar chaves <code className="font-mono">.env</code> e alterar outros sites na mesma máquina.
                  </p>
                  <p className="text-slate-300">
                    <strong className="text-slate-100">No Android:</strong> Fazer &ldquo;root no celular&rdquo; remove a proteção de isolamento (Sandbox) entre aplicativos, permitindo que um app malicioso leia mensagens e dados bancários de outros apps.
                  </p>
                </div>

                <div className="rounded-lg border border-emerald-500/30 bg-[#111827] p-4 space-y-2 text-xs">
                  <div className="flex items-center gap-2 font-semibold text-emerald-300">
                    <ShieldCheck className="h-4 w-4" />
                    <span>Regra de Ouro: Menor Privilégio (www-data / sudo)</span>
                  </div>
                  <p className="text-slate-300">
                    Servidores web devem rodar com usuário restrito (<code className="font-mono text-emerald-300">www-data</code> ou <code className="font-mono text-emerald-300">node</code>), sem poder de administrador.
                  </p>
                  <p className="text-slate-300">
                    Use <code className="font-mono text-sky-300">sudo comando</code> apenas no instante em que precisar atualizar o sistema ou configurar o firewall, e proteja arquivos secretos com <code className="font-mono text-sky-300">chmod 600 .env</code>.
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* MODULE 5: WHERE WEB CODE LIVES & HOSTING PROGRAMS */}
          {activeModule === 'hospedagem_codigos' && (
            <div className="space-y-5 rounded-xl border border-slate-800 bg-[#0B0F17] p-5">
              <div>
                <h4 className="font-display text-base font-semibold text-slate-100">
                  Onde Ficam Alocados os Códigos de uma Página & Programas de Hospedagem
                </h4>
                <p className="mt-1 text-xs text-slate-400">
                  Quando um site vai para o ar, os arquivos não ficam &ldquo;soltos na nuvem&rdquo;: eles moram em pastas reais dentro do disco do servidor hospedado.
                </p>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#070A10] p-4 font-mono text-xs text-slate-300">
                <div className="mb-2 flex items-center gap-2 font-sans text-xs font-semibold text-sky-400">
                  <FolderTree className="h-4 w-4" />
                  <span>Estrutura Real de Pastas em um Servidor Linux</span>
                </div>
                <pre className="leading-relaxed whitespace-pre-wrap">{`/
├── etc/nginx/sites-available/meusite.conf   <- Regras HTTPS, Proxy e Cabeçalhos (CSP/HSTS)
├── var/www/meusite/
│   ├── dist/index.html + assets/            <- Código visual (HTML, CSS, JS) entregue ao navegador
│   ├── server.ts                            <- Código do servidor backend (rotas /api/*)
│   └── .env  (chmod 600)                    <- NUNCA acessível pelo navegador! Guarda senhas e APIs
└── var/log/nginx/access.log                 <- Registro de cada IP e requisição que bateu no servidor`}</pre>
              </div>

              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                {HOSTING_PROGRAMS.map((prog) => (
                  <div key={prog.name} className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-1.5 text-xs">
                    <div className="flex items-center gap-2 font-semibold text-sky-300">
                      <Server className="h-3.5 w-3.5" />
                      <span>{prog.name}</span>
                    </div>
                    <p className="text-[11px] text-slate-400">{prog.category}</p>
                    <p className="text-slate-300">{prog.purpose}</p>
                    <p className="font-mono text-[11px] text-emerald-300">Onde fica: {prog.whereCodeLives}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* MODULE 6: MOBILE INVASION, TROJAN & TERMINALS */}
          {activeModule === 'celular_trojan' && (
            <div className="space-y-5 rounded-xl border border-slate-800 bg-[#0B0F17] p-5">
              <h4 className="font-display text-base font-semibold text-slate-100">
                Como Entram no Celular, O que é Trojan e Quais Terminais Existem
              </h4>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2 text-xs">
                <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-2">
                  <div className="flex items-center gap-2 font-semibold text-sky-400">
                    <Smartphone className="h-4 w-4" />
                    <span>Como Invasores Entram em Celulares (Android / iPhone)</span>
                  </div>
                  <p className="leading-relaxed text-slate-300">
                    <strong className="text-slate-100">1. Códigos mal programados no App:</strong> Se o app envia tokens em HTTP puro (<code className="text-amber-300">cleartextTrafficPermitted=&quot;true&quot;</code>), guarda chaves fixas no APK/IPA ou não valida certificados SSL, invasores interceptam no Wi-Fi.
                  </p>
                  <p className="leading-relaxed text-slate-300">
                    <strong className="text-slate-100">2. Porta ADB 5555 aberta:</strong> Deixar a depuração sem fio ligada permite que alguém na mesma rede instale apps ocultos via comando <code className="font-mono">adb connect</code>.
                  </p>
                  <p className="leading-relaxed text-slate-300">
                    <strong className="text-slate-100">3. APKs falsos e Phishing:</strong> O usuário instala um app fora da loja oficial que pede permissão de <code className="text-red-300">Acessibilidade</code> ou <code className="text-red-300">Ler SMS</code>.
                  </p>
                </div>

                <div className="rounded-lg border border-red-500/30 bg-[#111827] p-4 space-y-2">
                  <div className="flex items-center gap-2 font-semibold text-red-400">
                    <ShieldAlert className="h-4 w-4" />
                    <span>O que Significa Trojan (Cavalo de Troia)?</span>
                  </div>
                  <p className="leading-relaxed text-slate-300">
                    Um <strong className="text-slate-100">Trojan</strong> é um programa que parece útil e inofensivo (ex: um jogo gratuito, falso atualizador ou PDF modificado), mas traz código oculto por dentro.
                  </p>
                  <p className="leading-relaxed text-slate-300">
                    Em vez de tentar invadir uma porta fechada de fora para dentro, o Trojan faz o aparelho da vítima abrir uma{' '}
                    <strong className="text-amber-300">conexão de saída (Reverse Shell)</strong> até o servidor do atacante. Assim ele dribla o firewall comum e rouba fotos, senhas digitadas e códigos 2FA.
                  </p>
                  <p className="leading-relaxed text-emerald-300">
                    <strong>Defesa:</strong> nunca instalar APKs desconhecidos, checar hash SHA-256, manter sistema atualizado e auditar permissões.
                  </p>
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
                <p className="text-xs font-semibold text-slate-100">
                  Quais São os Terminais de Acesso Usados por Desenvolvedores e Auditores?
                </p>
                <div className="mt-3 grid grid-cols-1 gap-2.5 sm:grid-cols-3 text-xs">
                  <div className="rounded border border-slate-800 bg-[#0B0F17] p-3">
                    <p className="font-semibold text-sky-400">Android: Termux & ADB Shell</p>
                    <p className="mt-1 text-slate-400">
                      O <strong>Termux</strong> roda comandos Linux direto no Android sem precisar de root. O <strong>ADB Shell</strong> conecta via USB do PC ao aparelho.
                    </p>
                  </div>
                  <div className="rounded border border-slate-800 bg-[#0B0F17] p-3">
                    <p className="font-semibold text-sky-400">Linux & Mac: Bash / Zsh / SSH</p>
                    <p className="mt-1 text-slate-400">
                      O terminal nativo do Mac (Zsh) e do Linux (Bash) usa <code className="text-sky-300">ssh usuario@ip</code> para administrar servidores com segurança.
                    </p>
                  </div>
                  <div className="rounded border border-slate-800 bg-[#0B0F17] p-3">
                    <p className="font-semibold text-sky-400">Windows: PowerShell / WSL2</p>
                    <p className="mt-1 text-slate-400">
                      Permite executar SSH nativo, testar conexões (<code className="text-sky-300">Test-NetConnection</code>) e rodar Linux via WSL2.
                    </p>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* MODULE 7: ETHICAL HACKER & DEFENSE TOOLS */}
          {activeModule === 'ferramentas_hacker' && (
            <div className="space-y-4 rounded-xl border border-slate-800 bg-[#0B0F17] p-5">
              <div>
                <h4 className="font-display text-base font-semibold text-slate-100">
                  Programas de Segurança & Auditoria e Como Operam os Terminais (Uso Ético e Defensivo)
                </h4>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">
                  Em cibersegurança profissional, as mesmas ferramentas que testam vulnerabilidades são usadas por{' '}
                  <strong className="text-slate-200">Analistas de Defesa (Blue Team)</strong> e{' '}
                  <strong className="text-slate-200">Pentesters Éticos (Red Team autorizado)</strong> para encontrar e corrigir falhas ANTES de invasores reais. Nunca teste sistemas de terceiros sem autorização por escrito.
                </p>
              </div>

              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                {AUDIT_AND_DEFENSE_TOOLS.map((tool) => (
                  <div key={tool.name} className="rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-1.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-100">{tool.name}</span>
                      <span
                        className={`font-medium ${
                          tool.side.startsWith('Defesa') ? 'text-emerald-400' : 'text-sky-400'
                        }`}
                      >
                        {tool.side}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400">Plataformas: {tool.platform}</p>
                    <p className="leading-relaxed text-slate-300">{tool.howItOperates}</p>
                  </div>
                ))}
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#111827] p-4 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="font-semibold text-sky-300">
                    Passo a Passo: Como Um Administrador Opera o Terminal para Proteger um Servidor
                  </p>
                  <button
                    type="button"
                    onClick={() => setActiveModule('laboratorio')}
                    className="rounded-md bg-sky-600 px-3 py-1 text-[11px] font-medium text-white hover:bg-sky-500"
                  >
                    Abrir Imagens, Vídeos & Guia de Comandos
                  </button>
                </div>
                <ol className="mt-2 list-decimal space-y-1.5 pl-4 text-slate-300">
                  <li><code className="font-mono text-sky-300">whoami</code> e <code className="font-mono text-sky-300">pwd</code> — Confirma com qual usuário e em qual pasta você está trabalhando.</li>
                  <li><code className="font-mono text-sky-300">cd /var/www/sentinela-web</code> e <code className="font-mono text-sky-300">ls -la</code> — Entra no diretório do site e verifica se o <code className="font-mono">.env</code> está trancado (<code className="font-mono">chmod 600 .env</code>).</li>
                  <li><code className="font-mono text-sky-300">ss -tulpn</code> — Lista todas as portas TCP/UDP que estão abertas ouvindo conexões.</li>
                  <li><code className="font-mono text-sky-300">ufw deny 23</code> / <code className="font-mono text-sky-300">ufw deny 3306</code> — Fecha portas perigosas que não deveriam ficar públicas.</li>
                  <li><code className="font-mono text-sky-300">curl -I https://seusite.com</code> e <code className="font-mono text-sky-300">adb usb</code> — Valida cabeçalhos HTTPS e fecha a porta Wi-Fi 5555 do celular.</li>
                </ol>
              </div>
            </div>
          )}

          {/* MODULE 8: VISUAL GALLERY + ANIMATED VIDEO LESSONS + INTERACTIVE TERMINAL + COMPLETE COMMAND GUIDE */}
          {activeModule === 'laboratorio' && (
            <div className="space-y-6">
              {/* SECTION A: Real Terminal Process Images */}
              <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-5 space-y-4">
                <div>
                  <div className="flex items-center gap-2">
                    <ImageIcon className="h-4 w-4 text-sky-400" />
                    <h4 className="font-display text-base font-semibold text-slate-100">
                      Imagens Reais do Funcionamento no Terminal (Linux, Portas, Android & Rede)
                    </h4>
                  </div>
                  <p className="mt-0.5 text-xs text-slate-400">
                    Clique em qualquer imagem para ampliar em tela cheia e explicar visualmente aos alunos o processo acontecendo no terminal.
                  </p>
                </div>

                <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                  {TERMINAL_VISUAL_GALLERY.map((item) => (
                    <div
                      key={item.id}
                      className="overflow-hidden rounded-lg border border-slate-800 bg-[#111827] flex flex-col"
                    >
                      <button
                        type="button"
                        onClick={() => setZoomedVisual(item)}
                        className="group relative aspect-video w-full overflow-hidden bg-slate-950 text-left"
                        title="Clique para ampliar"
                      >
                        <img
                          src={item.imageUrl}
                          alt={item.title}
                          referrerPolicy="no-referrer"
                          className="h-full w-full object-cover transition-transform duration-300 group-hover:scale-[1.03]"
                        />
                        <span className="absolute right-2.5 bottom-2.5 rounded bg-slate-950/85 px-2 py-1 text-[10px] font-medium text-sky-300 border border-sky-500/40">
                          Ampliar imagem
                        </span>
                      </button>
                      <div className="p-3.5 space-y-1.5 text-xs flex-1">
                        <p className="font-semibold text-slate-100">{item.title}</p>
                        <p className="font-mono text-[11px] text-emerald-300">{item.commandsShown}</p>
                        <p className="leading-relaxed text-slate-300">{item.caption}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* SECTION B: Interactive Terminal Video-Lesson Simulator */}
              <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-5 space-y-4">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <div>
                    <div className="flex items-center gap-2">
                      <Film className="h-4 w-4 text-sky-400" />
                      <h4 className="font-display text-base font-semibold text-slate-100">
                        Vídeo-Aulas Animadas no Terminal (Passo a Passo Ao Vivo)
                      </h4>
                    </div>
                    <p className="mt-0.5 text-xs text-slate-400">
                      Escolha uma vídeo-aula abaixo e aperte Reproduzir para ver os comandos sendo digitados em tempo real com explicação passo a passo.
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        if (!videoPlaying && videoStepIndex === activeVideo.steps.length - 1 && videoShowOutput) {
                          selectVideoLesson(activeVideoIndex, true);
                        } else {
                          setVideoPlaying((p) => !p);
                        }
                      }}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500"
                    >
                      {videoPlaying ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                      <span>{videoPlaying ? 'Pausar Vídeo' : 'Reproduzir Vídeo'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => selectVideoLesson(activeVideoIndex, true)}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-[#111827] px-2.5 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
                      title="Reiniciar vídeo-aula"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      <span>Repetir</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setVideoFastSpeed((f) => !f)}
                      className={`rounded-lg border px-2.5 py-1.5 text-xs font-mono ${
                        videoFastSpeed
                          ? 'border-sky-500/60 bg-sky-950/50 text-sky-300'
                          : 'border-slate-700 bg-[#111827] text-slate-300'
                      }`}
                    >
                      {videoFastSpeed ? '1.5x' : '1.0x'}
                    </button>
                  </div>
                </div>

                {/* Video Lesson Picker Tabs */}
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  {TERMINAL_VIDEO_LESSONS.map((vid, idx) => {
                    const selected = idx === activeVideoIndex;
                    return (
                      <button
                        key={vid.id}
                        type="button"
                        onClick={() => selectVideoLesson(idx, true)}
                        className={`rounded-lg border p-3 text-left transition-colors ${
                          selected
                            ? 'border-sky-500/70 bg-sky-950/35'
                            : 'border-slate-800 bg-[#111827] hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-slate-100">{vid.title}</span>
                        </div>
                        <p className="mt-1 text-[11px] text-sky-300">{vid.durationLabel}</p>
                        <p className="mt-1 text-[11px] text-slate-400">{vid.description}</p>
                      </button>
                    );
                  })}
                </div>

                {/* Simulated Video Terminal Viewport */}
                <div className="overflow-hidden rounded-xl border border-slate-700 bg-[#05070C]">
                  {/* Video Top Bar */}
                  <div className="flex items-center justify-between border-b border-slate-800 bg-[#0F1624] px-4 py-2 text-[11px] text-slate-400">
                    <span className="font-mono text-slate-200">
                      {activeVideo.environment}@sentinela-video:{activeVideo.nextCwdPerStep[videoStepIndex] ?? activeVideo.initialCwd}
                    </span>
                    <span className="tabular-nums text-sky-300">
                      Cena {videoStepIndex + 1} de {activeVideo.steps.length}
                    </span>
                  </div>

                  {/* Animated Terminal Frames */}
                  <div className="min-h-[220px] space-y-3 p-4 font-mono text-xs">
                    {activeVideo.steps.slice(0, videoStepIndex).map((pastStep, sIdx) => (
                      <div key={pastStep.command + sIdx} className="space-y-1 opacity-75">
                        <p className="text-emerald-400">
                          [{activeVideo.environment}@servidor {activeVideo.nextCwdPerStep[sIdx] ?? activeVideo.initialCwd}]$ {' '}
                          <span className="text-slate-100">{pastStep.command}</span>
                        </p>
                        <pre className="whitespace-pre-wrap leading-relaxed text-slate-300">{pastStep.output}</pre>
                      </div>
                    ))}

                    <div className="space-y-1.5 border-l-2 border-sky-500 pl-3">
                      <p className="text-emerald-400">
                        [{activeVideo.environment}@servidor {activeVideo.nextCwdPerStep[videoStepIndex] ?? activeVideo.initialCwd}]$ {' '}
                        <span className="text-white font-semibold">
                          {currentVideoStep.command.slice(0, videoTypedChars)}
                        </span>
                        <span className="inline-block h-3.5 w-1.5 translate-y-0.5 bg-sky-400 align-middle" />
                      </p>
                      {videoShowOutput && (
                        <pre className="whitespace-pre-wrap leading-relaxed text-sky-100">
                          {currentVideoStep.output}
                        </pre>
                      )}
                    </div>
                  </div>

                  {/* Narration Subtitle Box & Step Scrubber */}
                  <div className="border-t border-slate-800 bg-[#0B111E] px-4 py-3 space-y-2.5">
                    <p className="text-xs leading-relaxed text-amber-200">
                      <strong className="text-amber-300">Explicação do vídeo:</strong> {currentVideoStep.narration}
                    </p>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={videoStepIndex === 0}
                          onClick={() => jumpVideoStep(videoStepIndex - 1)}
                          className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-200 disabled:opacity-40"
                        >
                          <ChevronLeft className="h-3.5 w-3.5" />
                          <span>Anterior</span>
                        </button>
                        <button
                          type="button"
                          disabled={videoStepIndex >= activeVideo.steps.length - 1}
                          onClick={() => jumpVideoStep(videoStepIndex + 1)}
                          className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-200 disabled:opacity-40"
                        >
                          <span>Próximo Passo</span>
                          <ChevronRight className="h-3.5 w-3.5" />
                        </button>
                      </div>

                      <button
                        type="button"
                        onClick={() => void runTerminalCommand(currentVideoStep.command, true)}
                        className="rounded border border-emerald-500/40 bg-emerald-600/15 px-2.5 py-1 text-[11px] font-medium text-emerald-300 hover:bg-emerald-600/25"
                      >
                        Testar este comando no Terminal Real abaixo
                      </button>
                    </div>
                  </div>
                </div>
              </div>

              {/* SECTION C: Live Interactive Multi-OS Terminal with Real CWD Directory Navigation */}
              <div ref={liveTerminalRef} className="rounded-xl border border-slate-800 bg-[#0B0F17] p-5 space-y-4">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <div>
                    <div className="flex items-center gap-2">
                      <Terminal className="h-4 w-4 text-emerald-400" />
                      <h4 className="font-display text-base font-semibold text-slate-100">
                        Terminal Interativo Real (Diretórios Linux, Android ADB/Termux & Mac)
                      </h4>
                    </div>
                    <p className="mt-0.5 text-xs text-slate-400">
                      Navegue pelas pastas reais (<code className="text-sky-300">cd</code>, <code className="text-sky-300">ls -la</code>, <code className="text-sky-300">pwd</code>, <code className="text-sky-300">tree</code>, <code className="text-sky-300">cat</code>), feche portas ou consulte DNS e HTTPS reais.
                    </p>
                  </div>

                  {/* Terminal Environment Switcher */}
                  <div className="flex items-center gap-1 rounded-lg border border-slate-800 bg-[#111827] p-1 text-xs">
                    {(
                      [
                        { id: 'linux', label: 'Linux Servidor' },
                        { id: 'android', label: 'Android ADB/Termux' },
                        { id: 'mac', label: 'Mac / Rede' },
                      ] as const
                    ).map((env) => (
                      <button
                        key={env.id}
                        type="button"
                        onClick={() => {
                          setTermEnv(env.id);
                          setTermCwd(
                            env.id === 'android'
                              ? '/data/data/com.termux/files/home'
                              : env.id === 'mac'
                              ? '/Users/raimundo/projetos/sentinela-web'
                              : '/var/www/sentinela-web',
                          );
                        }}
                        className={`rounded-md px-2.5 py-1 font-medium transition-colors ${
                          termEnv === env.id
                            ? 'bg-sky-600 text-white'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {env.label}
                      </button>
                    ))}
                  </div>
                </div>

                {/* Quick Linux Directory & File Access Buttons */}
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] font-medium text-emerald-300">Diretórios & Arquivos Linux:</span>
                    {[
                      'pwd',
                      'cd /var/www/sentinela-web',
                      'ls -la',
                      'tree',
                      'cat .env',
                      'chmod 600 .env',
                      'cd /etc/nginx',
                      'cat /etc/nginx/site',
                      'cd /var/log/nginx',
                      'tail access.log',
                      'grep 401 access.log',
                      'find /var/www -name *.env',
                      'ps aux',
                      'cd ..',
                    ].map((cmd) => (
                      <button
                        key={cmd}
                        type="button"
                        disabled={termRunning}
                        onClick={() => void runTerminalCommand(cmd)}
                        className="rounded border border-emerald-500/30 bg-[#0C1618] px-2 py-1 font-mono text-[11px] text-emerald-300 transition-colors hover:border-emerald-400/60 hover:text-emerald-200"
                      >
                        {cmd}
                      </button>
                    ))}
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] font-medium text-sky-300">Rede, Firewall & Celular:</span>
                    {[
                      'help',
                      'whoami',
                      'ss -tulpn',
                      'ufw status',
                      'ufw deny 3306',
                      'ufw deny 5555',
                      'fail2ban-client status',
                      'adb devices',
                      'adb usb',
                      'dig google.com',
                      'curl -I https://google.com',
                      'reset-lab',
                    ].map((cmd) => (
                      <button
                        key={cmd}
                        type="button"
                        disabled={termRunning}
                        onClick={() => void runTerminalCommand(cmd)}
                        className="rounded border border-slate-700 bg-[#111827] px-2 py-1 font-mono text-[11px] text-sky-300 transition-colors hover:border-sky-500/60 hover:text-sky-200"
                      >
                        {cmd}
                      </button>
                    ))}
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] font-medium text-amber-300">Fechar Vulnerabilidades (Alvo Real):</span>
                    {[
                      'visitantes',
                      'auditar https://google.com',
                      'fechar https://google.com',
                      'conectar-device',
                      'devices',
                      'fechar-porta 3306',
                      'fechar-porta 5555',
                    ].map((cmd) => (
                      <button
                        key={cmd}
                        type="button"
                        disabled={termRunning}
                        onClick={() => void runTerminalCommand(cmd)}
                        className="rounded border border-amber-500/35 bg-[#1B160C] px-2 py-1 font-mono text-[11px] text-amber-300 transition-colors hover:border-amber-400/70 hover:text-amber-200"
                      >
                        {cmd}
                      </button>
                    ))}
                  </div>
                </div>

                {/* Terminal Output Screen */}
                <div className="max-h-[340px] space-y-3 overflow-y-auto rounded-lg border border-slate-800 bg-[#05070C] p-4 font-mono text-xs">
                  {termHistory.map((item) => (
                    <div key={item.id} className="space-y-1 border-b border-slate-800/60 pb-2.5 last:border-b-0 last:pb-0">
                      <p className="text-emerald-400">
                        [{item.env}@sentinela-lab <span className="text-sky-300">{item.cwd}</span>]$ <span className="text-slate-100">{item.command}</span>
                      </p>
                      <pre className="whitespace-pre-wrap leading-relaxed text-slate-300">{item.output}</pre>
                      {item.explanation && (
                        <p className="font-sans text-[11px] text-sky-300/90">
                          Como age: {item.explanation}
                        </p>
                      )}
                    </div>
                  ))}
                </div>

                {/* Terminal Command Prompt */}
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    void runTerminalCommand();
                  }}
                  className="flex gap-2"
                >
                  <div className="relative flex-1">
                    <span className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 font-mono text-xs text-emerald-400">
                      $
                    </span>
                    <input
                      type="text"
                      value={termCmd}
                      onChange={(e) => setTermCmd(e.target.value)}
                      placeholder={`Pasta atual: ${termCwd} — digite cd, ls -la, cat .env, chmod 600 .env, ss -tulpn...`}
                      className="w-full rounded-lg border border-slate-700 bg-[#111827] py-2 pr-3 pl-7 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={termRunning || !termCmd.trim()}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${termRunning ? 'animate-spin' : ''}`} />
                    <span>Executar</span>
                  </button>
                </form>
              </div>

              {/* SECTION D: Complete Command Reference ("Como Funciona e Como Age") */}
              <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-5 space-y-4">
                <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <div>
                    <h4 className="font-display text-base font-semibold text-slate-100">
                      Explicação Completa de Todos os Comandos: Como Funciona e Como Age
                    </h4>
                    <p className="mt-0.5 text-xs text-slate-400">
                      Todos os comandos Linux de diretórios/arquivos, firewall, auditoria de rede e celular explicados passo a passo.
                    </p>
                  </div>

                  <div className="relative w-full sm:w-64">
                    <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                    <input
                      type="text"
                      value={cmdSearch}
                      onChange={(e) => setCmdSearch(e.target.value)}
                      placeholder="Buscar comando (ex: cd, ls, chmod, ss)"
                      className="w-full rounded-lg border border-slate-700 bg-[#111827] py-1.5 pr-3 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                    />
                  </div>
                </div>

                {/* Category Filter Tabs */}
                <div className="flex flex-wrap gap-1.5 border-b border-slate-800 pb-3 text-xs">
                  {(
                    [
                      'Todos',
                      'Diretórios & Arquivos Linux',
                      'Rede, Portas & Firewall',
                      'Celular Android & Auditoria',
                    ] as const
                  ).map((cat) => (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => setCmdCategoryFilter(cat)}
                      className={`rounded-md border px-2.5 py-1 font-medium transition-colors ${
                        cmdCategoryFilter === cat
                          ? 'border-sky-500/60 bg-sky-600/20 text-sky-200'
                          : 'border-slate-800 bg-[#111827] text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {cat}
                    </button>
                  ))}
                </div>

                {/* Command Cards Grid */}
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  {filteredCommandDocs.map((doc) => (
                    <div
                      key={doc.command}
                      className="flex flex-col justify-between rounded-lg border border-slate-800 bg-[#111827] p-4 space-y-2.5 text-xs"
                    >
                      <div className="space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <code className="font-mono text-sm font-bold text-emerald-300">{doc.command}</code>
                          <span className="text-[10px] font-medium text-sky-400">{doc.category}</span>
                        </div>
                        <p className="font-medium text-slate-100">{doc.summary}</p>
                        <p className="leading-relaxed text-slate-300">
                          <strong className="text-sky-300">Como funciona:</strong> {doc.howItWorks}
                        </p>
                        <p className="leading-relaxed text-slate-300">
                          <strong className="text-amber-300">Como age na prática:</strong> {doc.howItActs}
                        </p>
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-2.5">
                        <code className="font-mono text-[11px] text-slate-400">{doc.example}</code>
                        <button
                          type="button"
                          onClick={() => void runTerminalCommand(doc.sampleCmd, true)}
                          className="inline-flex items-center gap-1 rounded border border-sky-500/40 bg-sky-600/15 px-2.5 py-1 font-mono text-[11px] font-medium text-sky-200 transition-colors hover:bg-sky-600/30"
                        >
                          <Play className="h-3 w-3" />
                          <span>Executar no Terminal</span>
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Lab 2: Write & Evaluate Security Defense Scripts */}
              <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <Code2 className="h-4 w-4 text-sky-400" />
                      <h4 className="font-display text-base font-semibold text-slate-100">
                        Editor de Prática: Escreva Seus Códigos de Proteção
                      </h4>
                    </div>
                    <p className="mt-0.5 text-xs text-slate-400">
                      Escreva ou peça aos alunos para completar configurações de proteção (HTTP, CSP, UFW, Android) e clique para avaliar automaticamente.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setStudentCode(STARTER_DEFENSE_CODE)}
                    className="rounded-lg border border-slate-700 bg-[#111827] px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                  >
                    Restaurar Modelo
                  </button>
                </div>

                <textarea
                  value={studentCode}
                  onChange={(e) => setStudentCode(e.target.value)}
                  rows={8}
                  spellCheck={false}
                  className="w-full rounded-lg border border-slate-700 bg-[#05070C] p-3.5 font-mono text-xs leading-relaxed text-slate-100 focus:border-sky-500 focus:outline-none"
                />

                <div className="flex items-center justify-between gap-3">
                  <button
                    type="button"
                    disabled={validatingCode || !studentCode.trim()}
                    onClick={handleValidateStudentCode}
                    className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-emerald-500 disabled:opacity-50"
                  >
                    <Cpu className="h-3.5 w-3.5" />
                    <span>{validatingCode ? 'Avaliando...' : 'Testar e Avaliar Código de Defesa'}</span>
                  </button>

                  {validationResult && (
                    <span className="font-display text-sm font-bold text-sky-300 tabular-nums">
                      Nota de Blindagem: {validationResult.score}%
                    </span>
                  )}
                </div>

                {validationResult && (
                  <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                    {validationResult.checks.map((chk) => (
                      <div
                        key={chk.label}
                        className={`rounded-lg border p-3 text-xs ${
                          chk.passed
                            ? 'border-emerald-500/35 bg-emerald-950/20 text-emerald-200'
                            : 'border-amber-500/35 bg-amber-950/20 text-amber-200'
                        }`}
                      >
                        <div className="flex items-center gap-2 font-semibold">
                          {chk.passed ? (
                            <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                          ) : (
                            <Network className="h-3.5 w-3.5 shrink-0 text-amber-400" />
                          )}
                          <span>{chk.label}</span>
                        </div>
                        {!chk.passed && <p className="mt-1 text-[11px] text-amber-100/90">{chk.tip}</p>}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* MODULE 9: TEACHER'S NOTEBOOK & DOWNLOADABLE STUDY BOOKLET */}
          {activeModule === 'caderno' && (
            <div className="space-y-5 rounded-xl border border-slate-800 bg-[#0B0F17] p-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <NotebookPen className="h-4 w-4 text-sky-400" />
                    <h4 className="font-display text-base font-semibold text-slate-100">
                      Caderno de Aulas & Apostila Completa do Aluno
                    </h4>
                  </div>
                  <p className="mt-0.5 text-xs text-slate-400">
                    Escreva suas anotações de aula e baixe a apostila completa com todo o conteúdo de TCP/IP, portas, root, Trojan, comandos Linux e terminais.
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => {
                    const lines = [
                      '=== CADERNO DE CIBERSEGURANÇA DEFENSIVA — SENTINELAWEB ===',
                      'Professor: Raimundo Netto MP',
                      `Gerado em: ${new Date().toLocaleString('pt-BR')}`,
                      '',
                      '--- 1. ANOTAÇÕES DO PROFESSOR ---',
                      teacherNotes,
                      '',
                      '--- 2. CAMADAS TCP/IP & IP ---',
                      ...TCP_IP_LAYERS.map((l) => `${l.layer} (${l.protocols}): ${l.role} Ex: ${l.example}`),
                      '',
                      '--- 3. MAPA DAS PORTAS TCP/UDP ---',
                      ...ALL_PORTS_GUIDE.map(
                        (p) => `Porta ${p.port} (${p.service}): ${p.howItWorks} | Risco: ${p.attackRisk} | Defesa: ${p.howToDefend}`,
                      ),
                      '',
                      '--- 4. HOSPEDAGEM E ONDE FICAM OS CÓDIGOS ---',
                      ...HOSTING_PROGRAMS.map((h) => `${h.name}: ${h.purpose} | Local: ${h.whereCodeLives}`),
                      '',
                      '--- 5. PROGRAMAS DE AUDITORIA E DEFESA ---',
                      ...AUDIT_AND_DEFENSE_TOOLS.map((t) => `${t.name} (${t.side} - ${t.platform}): ${t.howItOperates}`),
                      '',
                      '--- 6. GUIA DE COMANDOS LINUX, DIRETÓRIOS & TERMINAL ---',
                      ...TERMINAL_COMMANDS_GUIDE.map(
                        (c) => `[${c.category}] ${c.command} -> ${c.summary} | Como funciona: ${c.howItWorks} | Como age: ${c.howItActs}`,
                      ),
                    ].join('\n');
                    const blob = new Blob([lines], { type: 'text/plain;charset=utf-8' });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = 'caderno_sentinelaweb_aulas.txt';
                    document.body.appendChild(a);
                    a.click();
                    a.remove();
                    URL.revokeObjectURL(url);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-sky-500 whitespace-nowrap"
                >
                  <Download className="h-3.5 w-3.5" />
                  <span>Baixar Apostila Completa (.txt)</span>
                </button>
              </div>

              <div className="space-y-2">
                <label htmlFor="caderno-notas" className="block text-xs font-medium text-slate-300">
                  Suas Anotações de Aula (salvas no navegador)
                </label>
                <textarea
                  id="caderno-notas"
                  value={teacherNotes}
                  onChange={(e) => setTeacherNotes(e.target.value)}
                  rows={10}
                  className="w-full rounded-lg border border-slate-700 bg-[#05070C] p-3.5 font-mono text-xs leading-relaxed text-slate-100 focus:border-sky-500 focus:outline-none"
                />
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] text-slate-500">
                    Use este caderno como roteiro durante suas aulas práticas com os alunos.
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      try {
                        localStorage.setItem('sentinela_caderno_aulas_v1', teacherNotes);
                        setNotesSavedNotice(true);
                        setTimeout(() => setNotesSavedNotice(false), 2000);
                      } catch {
                        // Storage quota ignored
                      }
                    }}
                    className="rounded-lg border border-emerald-500/40 bg-emerald-600/15 px-3.5 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-600/25"
                  >
                    {notesSavedNotice ? 'Anotações Salvas' : 'Salvar Anotações'}
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* MODULE 10: FIREBASE HOSTING & GITHUB DEPLOY */}
          {activeModule === 'firebase_github' && <FirebaseDeployPanel />}
        </div>
      </div>

      {/* Fullscreen Lightbox Modal for Real Terminal Images */}
      {zoomedVisual && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/90 p-4"
          role="dialog"
          aria-modal="true"
          onClick={() => setZoomedVisual(null)}
        >
          <div
            className="w-full max-w-4xl overflow-hidden rounded-xl border border-slate-700 bg-[#0B0F17]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
              <div>
                <h5 className="font-display text-sm font-semibold text-slate-100">{zoomedVisual.title}</h5>
                <p className="font-mono text-[11px] text-emerald-300">{zoomedVisual.commandsShown}</p>
              </div>
              <button
                type="button"
                onClick={() => setZoomedVisual(null)}
                className="rounded-lg border border-slate-700 bg-slate-900 p-1.5 text-slate-300 hover:text-white"
                aria-label="Fechar imagem"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="bg-black">
              <img
                src={zoomedVisual.imageUrl}
                alt={zoomedVisual.title}
                referrerPolicy="no-referrer"
                className="max-h-[70vh] w-full object-contain"
              />
            </div>
            <p className="border-t border-slate-800 px-4 py-3 text-xs leading-relaxed text-slate-300">
              {zoomedVisual.caption}
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
