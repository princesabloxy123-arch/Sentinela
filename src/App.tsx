import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Laptop,
  Link2,
  Lock,
  MessageSquare,
  RefreshCw,
  RotateCw,
  Search,
  Server,
  Shield,
  Smartphone,
  Trash2,
} from 'lucide-react';
import { ThreatGlobe3D } from './components/ThreatGlobe3D';
import { PortsAndVulnsPanel } from './components/PortsAndVulnsPanel';
import { ScriptsPanel } from './components/ScriptsPanel';
import { WhatsAppMobilePanel } from './components/WhatsAppMobilePanel';
import { ScanFloatingWindow } from './components/ScanFloatingWindow';
import { AdminAcademyPanel } from './components/AdminAcademyPanel';
import { TrialLockScreen } from './components/TrialLockScreen';
import { recordVisitorEvent, registerVisitorSession } from './utils/visitorTracker';
import {
  DEVICE_OS_GROUPS,
  type AttackVector,
  type MonitoredTarget,
  type NetworkTelemetry,
  type SecurityAnalysis,
  type SecurityScript,
  type SeverityLevel,
  type StackOption,
  type TargetType,
  type WhatsAppAlertLog,
} from './types/security';

type ActiveTab = 'ataques' | 'portas' | 'vulnerabilidades' | 'scripts' | 'whatsapp' | 'admin';

const STORAGE_TARGETS_KEY = 'sentinela_targets_v1';
const STORAGE_ZAP_KEY = 'sentinela_zap_v1';
const STORAGE_LOGS_KEY = 'sentinela_zap_logs_v1';

const HEADER_TABS: Array<{ id: ActiveTab; label: string }> = [
  { id: 'whatsapp', label: 'Celular & Devices' },
  { id: 'ataques', label: 'Ataques & Origens' },
  { id: 'portas', label: 'Portas & Rede' },
  { id: 'scripts', label: 'Scripts Prontos' },
];

const WORKSPACE_TABS: Array<{ id: ActiveTab; label: string }> = [
  { id: 'whatsapp', label: 'Celular & Devices' },
  { id: 'ataques', label: 'Ataques & Origens' },
  { id: 'portas', label: 'Portas & Rede' },
  { id: 'vulnerabilidades', label: 'Vulnerabilidades' },
  { id: 'scripts', label: 'Scripts Prontos' },
];

function getSeverityTextColor(severity: SeverityLevel): string {
  switch (severity) {
    case 'critica':
      return 'text-red-400';
    case 'alta':
      return 'text-amber-400';
    case 'media':
      return 'text-sky-400';
    case 'baixa':
      return 'text-emerald-400';
  }
}

function getSeverityLabelPt(severity: SeverityLevel): string {
  switch (severity) {
    case 'critica':
      return 'Crítica';
    case 'alta':
      return 'Alta';
    case 'media':
      return 'Média';
    case 'baixa':
      return 'Baixa';
  }
}

export default function App() {
  const [targets, setTargets] = useState<MonitoredTarget[]>(() => {
    try {
      const raw = localStorage.getItem(STORAGE_TARGETS_KEY);
      return raw ? (JSON.parse(raw) as MonitoredTarget[]) : [];
    } catch {
      return [];
    }
  });

  const [activeTargetId, setActiveTargetId] = useState<string | null>(() => {
    try {
      const raw = localStorage.getItem(STORAGE_TARGETS_KEY);
      const parsed = raw ? (JSON.parse(raw) as MonitoredTarget[]) : [];
      return parsed[0]?.id ?? null;
    } catch {
      return null;
    }
  });

  const [whatsappPhone, setWhatsappPhone] = useState<string>(() => {
    try {
      return localStorage.getItem(STORAGE_ZAP_KEY) ?? '';
    } catch {
      return '';
    }
  });

  const [autoAlertEnabled, setAutoAlertEnabled] = useState<boolean>(true);
  const [alertLogs, setAlertLogs] = useState<WhatsAppAlertLog[]>(() => {
    try {
      const raw = localStorage.getItem(STORAGE_LOGS_KEY);
      return raw ? (JSON.parse(raw) as WhatsAppAlertLog[]) : [];
    } catch {
      return [];
    }
  });

  const [activeTab, setActiveTab] = useState<ActiveTab>('whatsapp');
  const [sideTab, setSideTab] = useState<'celular' | 'rotas'>(() =>
    targets.length > 0 ? 'rotas' : 'celular',
  );
  const [copiedQuickPair, setCopiedQuickPair] = useState<boolean>(false);
  const [selectedAttackId, setSelectedAttackId] = useState<string | null>(null);
  const [pairCode] = useState<string>(() => {
    if (typeof window !== 'undefined') {
      const fromUrl = new URLSearchParams(window.location.search).get('pair');
      if (fromUrl && /^[a-zA-Z0-9_-]{4,32}$/.test(fromUrl)) {
        return fromUrl;
      }
      const saved = localStorage.getItem('sentinela_pair_code');
      if (saved) return saved;
      const created = `AND-${Math.random().toString(36).slice(2, 7).toUpperCase()}`;
      localStorage.setItem('sentinela_pair_code', created);
      return created;
    }
    return 'AND-LIVE1';
  });
  const [pairedStatusMessage, setPairedStatusMessage] = useState<string | undefined>();
  const [liveDeviceId, setLiveDeviceId] = useState<string | null>(null);
  const [autoRotateGlobe, setAutoRotateGlobe] = useState<boolean>(true);
  const [continuousMonitor, setContinuousMonitor] = useState<boolean>(false);
  const [dockExpanded, setDockExpanded] = useState<boolean>(true);

  // Add / Scan Form State (lives inside the 3D Globe)
  const [urlInput, setUrlInput] = useState<string>('');
  const [targetType, setTargetType] = useState<TargetType>('website');
  const [stackInput, setStackInput] = useState<StackOption>('nodejs_express');
  const [deviceModelInput, setDeviceModelInput] = useState<string>('');
  const [deviceOsInput, setDeviceOsInput] = useState<string>('Android 15');
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [scanError, setScanError] = useState<string | undefined>();
  const [scanFloatOpen, setScanFloatOpen] = useState<boolean>(false);
  const [scanPhase, setScanPhase] = useState<number>(0);
  const [scanTargetLabel, setScanTargetLabel] = useState<string>('');

  // Script Generation & WhatsApp Alert State
  const [isGeneratingScripts, setIsGeneratingScripts] = useState<boolean>(false);
  const [scriptError, setScriptError] = useState<string | undefined>();
  const [isSendingAlert, setIsSendingAlert] = useState<boolean>(false);
  const [alertError, setAlertError] = useState<string | undefined>();

  // 20-minute tasting lock screen state (server-verified + React memory unlock token)
  const [trialUnlockToken, setTrialUnlockToken] = useState<string | null>(null);
  const [trialRemainingSec, setTrialRemainingSec] = useState<number>(1200);
  const [trialLocked, setTrialLocked] = useState<boolean>(false);
  const [trialUnlocked, setTrialUnlocked] = useState<boolean>(false);
  const [trialPasscodeConfigured, setTrialPasscodeConfigured] = useState<boolean>(true);

  const urlInputRef = useRef<HTMLInputElement | null>(null);
  const tabSectionRef = useRef<HTMLElement | null>(null);

  const refreshTrialStatus = useCallback(async () => {
    try {
      const headers: Record<string, string> = {};
      if (trialUnlockToken) {
        headers['x-trial-unlock'] = trialUnlockToken;
      }
      const res = await fetch('/api/trial/status', { headers });
      if (!res.ok) return;
      const data = (await res.json()) as {
        remainingSeconds?: number;
        locked?: boolean;
        unlocked?: boolean;
        passcodeConfigured?: boolean;
      };
      if (typeof data.remainingSeconds === 'number') {
        setTrialRemainingSec(data.remainingSeconds);
      }
      setTrialLocked(Boolean(data.locked));
      setTrialUnlocked(Boolean(data.unlocked));
      setTrialPasscodeConfigured(Boolean(data.passcodeConfigured));
    } catch {
      // Fallback countdown continues in static environments
    }
  }, [trialUnlockToken]);

  useEffect(() => {
    void refreshTrialStatus();
    const syncTimer = window.setInterval(() => {
      void refreshTrialStatus();
    }, 15000);
    return () => window.clearInterval(syncTimer);
  }, [refreshTrialStatus]);

  useEffect(() => {
    if (trialUnlocked || trialLocked) return;
    const tick = window.setInterval(() => {
      setTrialRemainingSec((prev) => {
        if (prev <= 1) {
          setTrialLocked(true);
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(tick);
  }, [trialUnlocked, trialLocked]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_TARGETS_KEY, JSON.stringify(targets));
    } catch {
      // Storage quota ignored
    }
  }, [targets]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_ZAP_KEY, whatsappPhone);
    } catch {
      // Storage quota ignored
    }
  }, [whatsappPhone]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_LOGS_KEY, JSON.stringify(alertLogs.slice(0, 20)));
    } catch {
      // Storage quota ignored
    }
  }, [alertLogs]);

  const activeTarget = useMemo(
    () => targets.find((t) => t.id === activeTargetId) ?? targets[0],
    [targets, activeTargetId],
  );

  const attacks = useMemo<AttackVector[]>(
    () => activeTarget?.analysis?.attackVectors ?? [],
    [activeTarget],
  );

  const selectedAttack = useMemo(
    () => attacks.find((a) => a.id === selectedAttackId) ?? attacks[0] ?? null,
    [attacks, selectedAttackId],
  );

  const triggerWhatsAppPrepare = useCallback(
    async (target: MonitoredTarget, severity: SeverityLevel) => {
      const digits = whatsappPhone.replace(/\D/g, '');
      if (digits.length < 10) return;

      const openPorts =
        target.telemetry?.ports.filter((p) => p.status === 'open').map((p) => p.port) ?? [];

      try {
        const res = await fetch('/api/whatsapp/prepare', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            phone: digits,
            targetName: target.name,
            url: target.telemetry?.normalizedUrl ?? target.url,
            severity,
            summary: target.analysis?.summary,
            openPorts,
          }),
        });
        const data = (await res.json()) as {
          digits?: string;
          message?: string;
          waLink?: string;
          error?: string;
        };
        if (!res.ok || !data.waLink || !data.message || !data.digits) {
          throw new Error(data.error || 'Erro ao formatar alerta WhatsApp.');
        }

        const newLog: WhatsAppAlertLog = {
          id: `zap-${Date.now()}`,
          targetId: target.id,
          targetName: target.name,
          phone: data.digits,
          severity,
          message: data.message,
          timestamp: new Date().toISOString(),
          waLink: data.waLink,
          status: 'pronto_para_envio',
        };
        setAlertLogs((prev) => [newLog, ...prev].slice(0, 20));
      } catch (err) {
        setAlertError(err instanceof Error ? err.message : 'Erro ao preparar alerta.');
      }
    },
    [whatsappPhone],
  );

  useEffect(() => {
    if (!isScanning) return;
    setScanPhase(0);
    const id = window.setInterval(() => {
      setScanPhase((prev) => (prev < 3 ? prev + 1 : 3));
    }, 850);
    return () => window.clearInterval(id);
  }, [isScanning]);

  const runScan = useCallback(
    async (params: {
      existingId?: string;
      name?: string;
      url: string;
      type: TargetType;
      stack: StackOption;
      deviceModel?: string;
      deviceOs?: string;
      openFloating?: boolean;
    }) => {
      setIsScanning(true);
      setScanError(undefined);
      setScanTargetLabel(params.name || params.deviceModel || params.url || 'Alvo de Rede');
      if (params.openFloating !== false) {
        setScanFloatOpen(true);
      }

      try {
        const res = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            url: params.url,
            targetType: params.type,
            stack: params.stack,
            deviceModel: params.deviceModel,
            deviceOs: params.deviceOs,
          }),
        });

        const data = (await res.json()) as {
          telemetry?: NetworkTelemetry;
          analysis?: SecurityAnalysis;
          analysisError?: string;
          error?: string;
        };

        if (!res.ok || !data.telemetry) {
          throw new Error(data.error || 'Não foi possível concluir a varredura.');
        }

        void recordVisitorEvent({
          eventType: 'scan',
          targetLabel: `Varredura: ${data.telemetry.hostname} (${params.type})`,
          activeTab,
        });

        const nowIso = new Date().toISOString();
        const targetObj: MonitoredTarget = {
          id: params.existingId ?? `tgt-${Date.now()}`,
          name: params.name || params.deviceModel || data.telemetry.hostname,
          url: data.telemetry.normalizedUrl,
          type: params.type,
          stack: params.stack,
          deviceModel: params.deviceModel,
          deviceOs: params.deviceOs,
          autoMonitor: true,
          createdAt: nowIso,
          lastScanAt: nowIso,
          telemetry: data.telemetry,
          analysis: data.analysis,
          analysisError: data.analysisError,
        };

        setTargets((prev) => {
          const exists = prev.some((t) => t.id === targetObj.id);
          if (exists) {
            return prev.map((t) =>
              t.id === targetObj.id ? { ...t, ...targetObj, createdAt: t.createdAt } : t,
            );
          }
          return [targetObj, ...prev];
        });

        setActiveTargetId(targetObj.id);
        setSelectedAttackId(data.analysis?.attackVectors?.[0]?.id ?? null);
        if (params.openFloating !== false && params.type !== 'mobile_device') {
          setSideTab('rotas');
        }

        if (
          autoAlertEnabled &&
          whatsappPhone.replace(/\D/g, '').length >= 10 &&
          data.analysis &&
          (data.analysis.riskScoreLabel === 'Crítico' ||
            data.analysis.riskScoreLabel === 'Exposto')
        ) {
          await triggerWhatsAppPrepare(
            targetObj,
            data.analysis.riskScoreLabel === 'Crítico' ? 'critica' : 'alta',
          );
        }
        setScanFloatOpen(false);
      } catch (err) {
        setScanError(err instanceof Error ? err.message : 'Erro inesperado ao escanear alvo.');
      } finally {
        setIsScanning(false);
      }
    },
    [autoAlertEnabled, whatsappPhone, triggerWhatsAppPrepare],
  );



  const handleFormSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (targetType === 'mobile_device' && !urlInput.trim()) {
      await handleConnectCurrentDevice();
      return;
    }
    if (!urlInput.trim()) return;
    await runScan({
      name: targetType === 'mobile_device' && deviceModelInput.trim() ? deviceModelInput.trim() : undefined,
      url: urlInput.trim(),
      type: targetType,
      stack: targetType === 'mobile_device' ? 'android_mobile' : stackInput,
      deviceModel: targetType === 'mobile_device' ? deviceModelInput.trim() || 'Device Monitorado' : undefined,
      deviceOs: targetType === 'mobile_device' ? deviceOsInput : undefined,
    });
    setUrlInput('');
    setDeviceModelInput('');
  };

  const handleGenerateScripts = async (stack: StackOption) => {
    if (!activeTarget?.telemetry) return;
    setIsGeneratingScripts(true);
    setScriptError(undefined);

    try {
      const res = await fetch('/api/generate-scripts', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          telemetry: activeTarget.telemetry,
          stack,
        }),
      });
      const data = (await res.json()) as { scripts?: SecurityScript[]; error?: string };
      if (!res.ok || !data.scripts) {
        throw new Error(data.error || 'Erro ao gerar scripts.');
      }

      setTargets((prev) =>
        prev.map((t) =>
          t.id === activeTarget.id
            ? {
                ...t,
                stack,
                analysis: t.analysis
                  ? { ...t.analysis, securityScripts: data.scripts! }
                  : undefined,
              }
            : t,
        ),
      );
    } catch (err) {
      setScriptError(err instanceof Error ? err.message : 'Falha ao gerar scripts.');
    } finally {
      setIsGeneratingScripts(false);
    }
  };

  const handleManualWhatsAppAlert = async () => {
    if (!activeTarget) return;
    setIsSendingAlert(true);
    setAlertError(undefined);
    try {
      const sev: SeverityLevel =
        activeTarget.analysis?.riskScoreLabel === 'Crítico'
          ? 'critica'
          : activeTarget.analysis?.riskScoreLabel === 'Exposto'
          ? 'alta'
          : 'media';
      await triggerWhatsAppPrepare(activeTarget, sev);
    } finally {
      setIsSendingAlert(false);
    }
  };

  const handleRegisterMobile = async (device: {
    name: string;
    model: string;
    os: string;
    apiUrl: string;
  }) => {
    await runScan({
      name: device.name,
      url: device.apiUrl,
      type: 'mobile_device',
      stack: 'android_mobile',
      deviceModel: device.model,
      deviceOs: device.os,
    });
  };

  const handleRegisterSiteLink = async (site: {
    name: string;
    url: string;
    type: TargetType;
    stack: StackOption;
  }) => {
    await runScan({
      name: site.name,
      url: site.url,
      type: site.type,
      stack: site.stack,
    });
  };

  const upsertPairedDeviceResult = useCallback(
    async (entry: {
      pairCode: string;
      deviceName: string;
      deviceModel: string;
      osVersion: string;
      detectedIp: string;
      ipChangedAlert: boolean;
      previousIp?: string;
      lastHeartbeatAt: string;
      telemetry?: NetworkTelemetry;
      analysis?: SecurityAnalysis;
      analysisError?: string;
    }) => {
      if (!entry.telemetry) return;
      const targetId = `device-${entry.pairCode}`;
      const newTarget: MonitoredTarget = {
        id: targetId,
        name: entry.deviceName,
        url: entry.telemetry.normalizedUrl,
        type: 'mobile_device',
        stack: 'android_adb_termux',
        deviceModel: entry.deviceModel,
        deviceOs: entry.osVersion,
        autoMonitor: true,
        createdAt: entry.lastHeartbeatAt,
        lastScanAt: entry.lastHeartbeatAt,
        telemetry: entry.telemetry,
        analysis: entry.analysis,
        analysisError: entry.analysisError,
      };

      setTargets((prev) => {
        const exists = prev.some((t) => t.id === targetId);
        if (exists) {
          return prev.map((t) =>
            t.id === targetId
              ? {
                  ...t,
                  ...newTarget,
                  analysis: newTarget.analysis ?? t.analysis,
                }
              : t,
          );
        }
        return [newTarget, ...prev];
      });
      setActiveTargetId(targetId);
      setLiveDeviceId(entry.pairCode);
      if (entry.analysis?.attackVectors?.[0]?.id) {
        setSelectedAttackId(entry.analysis.attackVectors[0].id);
      }

      if (entry.ipChangedAlert && whatsappPhone.replace(/\D/g, '').length >= 10) {
        setPairedStatusMessage(
          `Alerta: IP do aparelho mudou de ${entry.previousIp ?? 'anterior'} para ${entry.detectedIp}.`,
        );
        await triggerWhatsAppPrepare(newTarget, 'alta');
      } else {
        setPairedStatusMessage(
          `Aparelho "${entry.deviceName}" conectado (${entry.detectedIp}) · Último sinal ${new Date(
            entry.lastHeartbeatAt,
          ).toLocaleTimeString('pt-BR')}.`,
        );
      }
    },
    [whatsappPhone, triggerWhatsAppPrepare],
  );

  const handleConnectCurrentDevice = useCallback(async () => {
    setIsScanning(true);
    setScanError(undefined);
    setPairedStatusMessage(undefined);
    setScanTargetLabel(
      deviceModelInput.trim() || `${deviceOsInput || 'Device'} Pareado`,
    );
    setScanFloatOpen(true);

    try {
      const nav = navigator as Navigator & {
        connection?: { effectiveType?: string; type?: string };
      };
      const ua = navigator.userAgent || '';
      const isAndroid = /android/i.test(ua);
      const connType = nav.connection?.type || nav.connection?.effectiveType || 'desconhecida';

      const res = await fetch('/api/device/inspect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          pairCode,
          deviceName: deviceModelInput.trim() || (isAndroid ? 'Meu Celular Android' : `Device (${deviceOsInput})`),
          deviceModel: deviceModelInput.trim() || (isAndroid ? 'Android Conectado' : deviceOsInput),
          osVersion: deviceOsInput || (isAndroid ? 'Android' : navigator.platform || 'Web'),
          connectionType: connType,
          isSecureContext: window.isSecureContext,
          runAiAnalysis: true,
          stack: 'android_adb_termux',
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Erro ao conectar dispositivo.');
      }

      await upsertPairedDeviceResult(data);
      void recordVisitorEvent({
        eventType: 'device_connect',
        targetLabel: `Conectou device: ${deviceOsInput || 'Dispositivo'}`,
        activeTab,
      });
      setScanFloatOpen(false);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Erro ao analisar este aparelho.';
      setScanError(msg);
      setPairedStatusMessage(msg);
    } finally {
      setIsScanning(false);
    }
  }, [pairCode, deviceModelInput, deviceOsInput, upsertPairedDeviceResult]);

  const handleCheckPairedDevice = useCallback(
    async (code: string, openFloating = true) => {
      setIsScanning(true);
      setPairedStatusMessage(undefined);
      setScanTargetLabel(`Celular Android (${code})`);
      if (openFloating) {
        setScanFloatOpen(true);
      }
      try {
        const res = await fetch(`/api/device/status/${encodeURIComponent(code)}`);
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.error || 'Aparelho ainda não conectou.');
        }
        await upsertPairedDeviceResult(data);
        setScanFloatOpen(false);
      } catch (err) {
        setPairedStatusMessage(
          err instanceof Error
            ? err.message
            : 'Abra o link de pareamento no navegador do seu celular Android primeiro.',
        );
      } finally {
        setIsScanning(false);
      }
    },
    [upsertPairedDeviceResult],
  );

  // Continuous 60-second background monitoring when enabled
  useEffect(() => {
    if (!continuousMonitor || !activeTarget) return;
    const timer = window.setInterval(() => {
      if (isScanning) return;
      if (activeTarget.url.startsWith('android-device://')) {
        const code = activeTarget.url.replace('android-device://', '');
        void handleCheckPairedDevice(code, false);
        return;
      }
      void runScan({
        existingId: activeTarget.id,
        name: activeTarget.name,
        url: activeTarget.url.startsWith('dispositivo-movel://') ? '' : activeTarget.url,
        type: activeTarget.type,
        stack: activeTarget.stack,
        deviceModel: activeTarget.deviceModel,
        deviceOs: activeTarget.deviceOs,
        openFloating: false,
      });
    }, 60000);
    return () => window.clearInterval(timer);
  }, [continuousMonitor, activeTarget, isScanning, runScan, handleCheckPairedDevice]);

  // Auto-pair when opened via /?pair=CODE on an Android phone
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const urlPair = params.get('pair');
    if (urlPair && /^[a-zA-Z0-9_-]{4,32}$/.test(urlPair)) {
      void handleConnectCurrentDevice();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Periodic 30-second live heartbeat when a device session is active
  useEffect(() => {
    if (!liveDeviceId) return;
    const timer = window.setInterval(async () => {
      try {
        const res = await fetch('/api/device/heartbeat', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            pairCode: liveDeviceId,
            isSecureContext: window.isSecureContext,
          }),
        });
        if (res.ok) {
          const data = await res.json();
          await upsertPairedDeviceResult(data);
        }
      } catch {
        // Silent heartbeat retry on next interval
      }
    }, 30000);
    return () => window.clearInterval(timer);
  }, [liveDeviceId, upsertPairedDeviceResult]);

  const handleGenerateAndroidScripts = (stack: StackOption) => {
    setStackInput(stack);
    navigateToTab('scripts');
    if (activeTarget?.telemetry) {
      void handleGenerateScripts(stack);
    } else {
      void handleConnectCurrentDevice().then(() => {
        // After connecting, user can generate or see scripts directly
      });
    }
  };

  const handleRemoveTarget = (id: string) => {
    setTargets((prev) => {
      const next = prev.filter((t) => t.id !== id);
      if (activeTargetId === id) {
        setActiveTargetId(next[0]?.id ?? null);
      }
      return next;
    });
  };

  // Global visitor device & screen activity tracker (recorded strictly for Admin Terminal Net)
  const activeTabRef = useRef<ActiveTab>(activeTab);
  useEffect(() => {
    activeTabRef.current = activeTab;
  }, [activeTab]);

  useEffect(() => {
    void registerVisitorSession(activeTabRef.current);
    void recordVisitorEvent({
      eventType: 'pageview',
      targetLabel: 'Abriu plataforma SentinelaWeb',
      activeTab: activeTabRef.current,
    });

    const keepAliveTimer = window.setInterval(() => {
      void registerVisitorSession(activeTabRef.current);
    }, 45000);

    const handleGlobalClick = (ev: MouseEvent) => {
      const targetEl = ev.target as HTMLElement | null;
      if (!targetEl) return;
      if (targetEl.closest('#admin-password') || (targetEl as HTMLInputElement).type === 'password') {
        return;
      }
      const interactive = targetEl.closest('button, a, select, input, [role="button"]') as HTMLElement | null;
      const rawText =
        interactive?.getAttribute('aria-label') ||
        interactive?.innerText?.trim() ||
        (interactive as HTMLInputElement | null)?.placeholder ||
        targetEl.tagName.toLowerCase();
      const label = rawText.replace(/\s+/g, ' ').slice(0, 120) || 'Clique na tela';
      const xPct = window.innerWidth > 0 ? (ev.clientX / window.innerWidth) * 100 : 50;
      const yPct = window.innerHeight > 0 ? (ev.clientY / window.innerHeight) * 100 : 50;
      void recordVisitorEvent({
        eventType: 'click',
        targetLabel: label,
        activeTab: activeTabRef.current,
        xPct,
        yPct,
      });
    };

    let lastScrollBucket = -1;
    let scrollTimer: number | null = null;
    const handleScroll = () => {
      if (scrollTimer) return;
      scrollTimer = window.setTimeout(() => {
        scrollTimer = null;
        const docHeight = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
        const pct = Math.round((window.scrollY / docHeight) * 100);
        const bucket = Math.floor(pct / 15);
        if (bucket !== lastScrollBucket) {
          lastScrollBucket = bucket;
          void recordVisitorEvent({
            eventType: 'scroll',
            targetLabel: `Rolou página até ${pct}%`,
            activeTab: activeTabRef.current,
          });
        }
      }, 1500);
    };

    window.addEventListener('click', handleGlobalClick, { passive: true });
    window.addEventListener('scroll', handleScroll, { passive: true });
    return () => {
      window.clearInterval(keepAliveTimer);
      if (scrollTimer) window.clearTimeout(scrollTimer);
      window.removeEventListener('click', handleGlobalClick);
      window.removeEventListener('scroll', handleScroll);
    };
  }, []);

  const navigateToTab = (tab: ActiveTab) => {
    setActiveTab(tab);
    void recordVisitorEvent({
      eventType: 'tab_change',
      targetLabel: `Abriu aba: ${tab}`,
      activeTab: tab,
    });
    tabSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const focusScannerInsideGlobe = () => {
    setDockExpanded(true);
    window.scrollTo({ top: 0, behavior: 'smooth' });
    window.setTimeout(() => urlInputRef.current?.focus(), 250);
  };

  const openPortsCount =
    activeTarget?.telemetry?.ports.filter((p) => p.status === 'open').length ?? 0;

  return (
    <div className="min-h-screen bg-[#0B0F17] text-slate-100">
      {/* Top Bar Contract: 3 zones separated by gap-8 */}
      <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-[#0B0F17]/95">
        <div className="mx-auto flex max-w-[1440px] items-center justify-between gap-2 px-3 py-2.5 sm:gap-4 sm:px-6 xl:gap-6">
          {/* Zone 1: Brand Wordmark + Protection Emblem + Owner Name + Security Subtitle */}
          <a
            href="#top"
            className="flex min-w-0 shrink items-center gap-2"
          >
            <svg
              width="30"
              height="30"
              viewBox="0 0 32 32"
              fill="none"
              xmlns="http://www.w3.org/2000/svg"
              aria-hidden="true"
              className="shrink-0"
            >
              <path
                d="M16 2.5L4.5 7.2V15.4C4.5 22.6 9.4 28.9 16 30.5C22.6 28.9 27.5 22.6 27.5 15.4V7.2L16 2.5Z"
                fill="#0F172A"
                stroke="#0EA5E9"
                strokeWidth="2"
              />
              <path
                d="M16 6.2L8 9.5V15.3C8 20.5 11.4 25.1 16 26.5C20.6 25.1 24 20.5 24 15.3V9.5L16 6.2Z"
                fill="#0EA5E9"
                fillOpacity="0.16"
              />
              <path
                d="M12.2 16.2L14.8 18.8L20 13.3"
                stroke="#38BDF8"
                strokeWidth="2.2"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5 whitespace-nowrap">
                <span className="font-display text-base font-bold tracking-tight leading-none text-slate-100 sm:text-lg">
                  SentinelaWeb
                </span>
                <span aria-hidden="true" className="hidden text-slate-600 sm:inline">
                  ·
                </span>
                <span className="hidden truncate max-w-[140px] sm:inline sm:max-w-none text-xs font-medium leading-none text-slate-300">
                  Raimundo Netto MP
                </span>
              </div>
              <p className="mt-1 truncate max-w-[155px] sm:max-w-[300px] xl:max-w-none text-[10px] sm:text-[11px] leading-none text-slate-400">
                Segurança e Monitoramento Device e Web · Rastreamento do Ataque e Portas Abertas
              </p>
            </div>
          </a>

          {/* Zone 2: 4 concise single-line navigation links */}
          <nav className="hidden items-center gap-4 lg:flex xl:gap-5" aria-label="Abas da plataforma">
            {HEADER_TABS.map((tab) => {
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => navigateToTab(tab.id)}
                  className={`border-b-2 py-1 text-sm font-medium transition-colors whitespace-nowrap shrink-0 ${
                    isActive
                      ? 'border-sky-500 text-slate-100'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: Always-Visible Trial Countdown + Admin Quick Access + Primary CTA */}
          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            <div
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2 py-1.5 sm:px-2.5 sm:py-2 font-mono text-[11px] font-semibold tabular-nums whitespace-nowrap shrink-0 ${
                trialUnlocked
                  ? 'border-emerald-500/40 bg-emerald-950/35 text-emerald-300'
                  : trialRemainingSec <= 120
                  ? 'border-amber-500/60 bg-amber-950/40 text-amber-300'
                  : 'border-sky-500/40 bg-sky-950/30 text-sky-200'
              }`}
              title="Tempo restante de degustação antes da tela de bloqueio"
            >
              <Clock className="h-3 w-3 shrink-0" />
              <span>
                {trialUnlocked
                  ? 'Liberado'
                  : `${String(Math.floor(trialRemainingSec / 60)).padStart(2, '0')}:${String(
                      trialRemainingSec % 60,
                    ).padStart(2, '0')}`}
              </span>
            </div>
            <button
              type="button"
              onClick={() => navigateToTab('admin')}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 sm:px-3 sm:py-2 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                activeTab === 'admin'
                  ? 'border-sky-500 bg-sky-950/60 text-sky-200'
                  : 'border-slate-700 bg-[#111827] text-slate-200 hover:border-sky-500/50 hover:text-white'
              }`}
            >
              <Lock className="h-3.5 w-3.5 text-sky-400" />
              <span className="hidden sm:inline">Painel Admin</span>
              <span className="sm:hidden">Admin</span>
            </button>
            <button
              type="button"
              onClick={focusScannerInsideGlobe}
              className="rounded-lg bg-sky-600 px-2.5 py-1.5 sm:px-3.5 sm:py-2 text-xs font-medium text-white transition-colors hover:bg-sky-500 whitespace-nowrap shrink-0"
            >
              <span className="hidden sm:inline">Inserir Link / Celular</span>
              <span className="sm:hidden">+ Link</span>
            </button>
          </div>
        </div>

        {/* Mobile / Tablet Top Nav Strip */}
        <nav
          className="flex items-center justify-between gap-4 overflow-x-auto border-t border-slate-800/80 px-4 py-2 lg:hidden"
          aria-label="Menu rápido"
        >
          <div className="flex items-center gap-4">
            {HEADER_TABS.map((tab) => {
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => navigateToTab(tab.id)}
                  className={`border-b-2 pb-0.5 text-xs font-medium whitespace-nowrap shrink-0 ${
                    isActive
                      ? 'border-sky-500 text-slate-100'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
            <button
              type="button"
              onClick={() => navigateToTab('admin')}
              className={`border-b-2 pb-0.5 text-xs font-medium whitespace-nowrap shrink-0 ${
                activeTab === 'admin'
                  ? 'border-sky-500 text-sky-300'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              Painel Admin
            </button>
          </div>
          <span className="shrink-0 font-mono text-[11px] text-sky-300 tabular-nums">
            {trialUnlocked
              ? 'Acesso Liberado'
              : `Degustação: ${String(Math.floor(trialRemainingSec / 60)).padStart(2, '0')}:${String(
                  trialRemainingSec % 60,
                ).padStart(2, '0')}`}
          </span>
        </nav>
      </header>

      <main id="top" className="mx-auto max-w-[1440px] space-y-6 px-4 py-5 sm:px-6">
        {/* TOP HERO: 3D Globe Right at the Top with Embedded Link & Device Dock + Side Options */}
        <section className="grid grid-cols-1 gap-5 lg:grid-cols-12 lg:items-stretch">
          {/* Left / Main Hero: 3D Globe with Embedded Link & Device Dock */}
          <div className="lg:col-span-8">
            <ThreatGlobe3D
              targetGeo={activeTarget?.telemetry?.geo}
              targetName={activeTarget?.name ?? 'Alvo'}
              attacks={attacks}
              selectedAttackId={selectedAttack?.id ?? null}
              onSelectAttack={(atk) => setSelectedAttackId(atk.id)}
              autoRotate={autoRotateGlobe}
              isScanning={isScanning}
            >
              {/* Embedded Dock Inside the 3D Globe Viewport (NO backdrop-blur over WebGL) */}
              <div className="absolute inset-x-3 bottom-3 z-20 mx-auto max-w-[920px]">
                {/* Collapse / Expand toggle + Globe Controls */}
                <div className="mb-1.5 flex items-center justify-between px-1">
                  <button
                    type="button"
                    onClick={() => setDockExpanded((v) => !v)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-700/80 bg-[#0B0F17]/95 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:border-slate-600"
                  >
                    {dockExpanded ? (
                      <>
                        <ChevronDown className="h-3.5 w-3.5 text-sky-400" />
                        <span>Ocultar Painel do Globo</span>
                      </>
                    ) : (
                      <>
                        <ChevronUp className="h-3.5 w-3.5 text-sky-400" />
                        <span>Inserir Link ou Dispositivo</span>
                      </>
                    )}
                  </button>

                  <button
                    type="button"
                    onClick={() => setAutoRotateGlobe((v) => !v)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-700/80 bg-[#0B0F17]/95 px-2.5 py-1 text-[11px] font-medium text-slate-300 hover:border-slate-600 hover:text-white"
                  >
                    <RotateCw className="h-3 w-3" />
                    <span>{autoRotateGlobe ? 'Pausar Giro' : 'Girar Globo'}</span>
                  </button>
                </div>

                {dockExpanded && (
                  <div className="rounded-xl border border-slate-700/90 bg-[#0B0F17]/95 p-3.5 shadow-xl">
                    <form onSubmit={handleFormSubmit} className="grid grid-cols-1 gap-2 sm:grid-cols-12">
                      {/* Target Type Selector */}
                      <div className="sm:col-span-2">
                        <label htmlFor="globe-target-type" className="sr-only">
                          Tipo de Alvo
                        </label>
                        <select
                          id="globe-target-type"
                          value={targetType}
                          onChange={(e) => setTargetType(e.target.value as TargetType)}
                          className="w-full rounded-lg border border-slate-700 bg-[#111827] px-2.5 py-2 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                        >
                          <option value="website">Site Web</option>
                          <option value="app_api">App / API</option>
                          <option value="mobile_device">Device (Android/iPhone/Mac)</option>
                        </select>
                      </div>

                      {/* Device OS Version (Android, iPhone, Mac) when Device selected */}
                      {targetType === 'mobile_device' && (
                        <div className="sm:col-span-3">
                          <label htmlFor="globe-device-os" className="sr-only">
                            Sistema e Versão do Device
                          </label>
                          <select
                            id="globe-device-os"
                            value={deviceOsInput}
                            onChange={(e) => setDeviceOsInput(e.target.value)}
                            className="w-full rounded-lg border border-slate-700 bg-[#111827] px-2.5 py-2 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                          >
                            {DEVICE_OS_GROUPS.map((group) => (
                              <optgroup key={group.platform} label={group.platform}>
                                {group.versions.map((ver) => (
                                  <option key={ver} value={ver}>
                                    {ver}
                                  </option>
                                ))}
                              </optgroup>
                            ))}
                          </select>
                        </div>
                      )}

                      {/* Device Name when Mobile/Device selected */}
                      {targetType === 'mobile_device' && (
                        <div className="sm:col-span-2">
                          <label htmlFor="globe-device-model" className="sr-only">
                            Nome ou Modelo do Device
                          </label>
                          <input
                            id="globe-device-model"
                            type="text"
                            value={deviceModelInput}
                            onChange={(e) => setDeviceModelInput(e.target.value)}
                            placeholder="Modelo (S24 / iPhone / Mac)"
                            className="w-full rounded-lg border border-slate-700 bg-[#111827] px-2.5 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                          />
                        </div>
                      )}

                      {/* URL / Endpoint Input */}
                      <div
                        className={`relative ${
                          targetType === 'mobile_device' ? 'sm:col-span-3' : 'sm:col-span-5'
                        }`}
                      >
                        <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                        <input
                          ref={urlInputRef}
                          type="text"
                          value={urlInput}
                          onChange={(e) => setUrlInput(e.target.value)}
                          placeholder={
                            targetType === 'mobile_device'
                              ? 'URL da API (opcional)'
                              : 'https://seusite.com.br ou api.app.com'
                          }
                          className="w-full rounded-lg border border-slate-700 bg-[#111827] py-2 pr-3 pl-8 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                        />
                      </div>

                      {/* Stack selector for generated scripts */}
                      {targetType !== 'mobile_device' && (
                        <div className="sm:col-span-3">
                          <label htmlFor="globe-stack" className="sr-only">
                            Stack do Projeto
                          </label>
                          <select
                            id="globe-stack"
                            value={stackInput}
                            onChange={(e) => setStackInput(e.target.value as StackOption)}
                            className="w-full rounded-lg border border-slate-700 bg-[#111827] px-2.5 py-2 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                          >
                            <option value="nodejs_express">Node.js / Express</option>
                            <option value="nginx">Nginx</option>
                            <option value="apache">Apache (.htaccess)</option>
                            <option value="firewall_ufw">Firewall UFW</option>
                            <option value="frontend_csp">Frontend CSP</option>
                            <option value="android_mobile">App Android / iOS</option>
                            <option value="android_adb_termux">Android (ADB / Termux)</option>
                          </select>
                        </div>
                      )}

                      {/* Scan Action */}
                      <div className="sm:col-span-2">
                        <button
                          type="button"
                          disabled={isScanning || (targetType !== 'mobile_device' && !urlInput.trim())}
                          onClick={() => {
                            if (targetType === 'mobile_device' && !urlInput.trim()) {
                              void handleConnectCurrentDevice();
                            } else {
                              void handleFormSubmit({ preventDefault: () => {} } as React.FormEvent);
                            }
                          }}
                          className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-sky-600 px-3 py-2 text-xs font-medium text-white transition-colors hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50 whitespace-nowrap"
                        >
                          <RefreshCw className={`h-3.5 w-3.5 ${isScanning ? 'animate-spin' : ''}`} />
                          <span>
                            {isScanning
                              ? 'Analisando...'
                              : targetType === 'mobile_device' && !urlInput.trim()
                              ? 'Conectar Celular'
                              : 'Escanear'}
                          </span>
                        </button>
                      </div>
                    </form>

                    {/* Footer row inside globe dock: quick test + continuous monitor */}
                    <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-2 text-[11px] text-slate-400">
                      <div className="flex flex-wrap items-center gap-2">
                        <span>Testar agora:</span>
                        {['https://google.com', 'https://github.com'].map((sample) => (
                          <button
                            key={sample}
                            type="button"
                            disabled={isScanning}
                            onClick={() =>
                              void runScan({
                                url: sample,
                                type: 'website',
                                stack: stackInput,
                              })
                            }
                            className="font-mono text-sky-400 underline decoration-sky-400/30 underline-offset-4 hover:text-sky-300"
                          >
                            {sample.replace('https://', '')}
                          </button>
                        ))}
                      </div>

                      <label className="flex cursor-pointer items-center gap-1.5 select-none">
                        <input
                          type="checkbox"
                          checked={continuousMonitor}
                          onChange={(e) => setContinuousMonitor(e.target.checked)}
                          className="h-3.5 w-3.5 rounded border-slate-700 bg-slate-900 accent-sky-500"
                        />
                        <span className="text-slate-300">Auto-varredura (60s)</span>
                      </label>
                    </div>

                    {scanError && (
                      <p className="mt-2 rounded border border-red-500/40 bg-red-950/40 px-2.5 py-1.5 text-xs text-red-200">
                        {scanError}
                      </p>
                    )}
                  </div>
                )}
              </div>
            </ThreatGlobe3D>
          </div>

          {/* Right Side Next to Globe: Quick Celular/Device Tab + Targets & Attack Origins */}
          <aside className="flex flex-col rounded-xl border border-slate-800/90 bg-[#111827] lg:col-span-4">
            {/* Top Panel Tabs right next to the 3D Globe */}
            <div className="grid grid-cols-2 border-b border-slate-800 bg-[#0B0F17]/60 p-1.5 gap-1.5 rounded-t-xl">
              <button
                type="button"
                onClick={() => setSideTab('celular')}
                className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold transition-colors ${
                  sideTab === 'celular'
                    ? 'bg-sky-600 text-white'
                    : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                }`}
              >
                <Smartphone className="h-3.5 w-3.5" />
                <span>Aba Celular / Device</span>
              </button>
              <button
                type="button"
                onClick={() => setSideTab('rotas')}
                className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold transition-colors ${
                  sideTab === 'rotas'
                    ? 'bg-sky-600 text-white'
                    : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                }`}
              >
                <Server className="h-3.5 w-3.5" />
                <span>Servidores & Ataques ({targets.length})</span>
              </button>
            </div>

            {sideTab === 'celular' ? (
              <div className="flex flex-1 flex-col justify-between space-y-4 p-4">
                <div className="space-y-3">
                  <div>
                    <h2 className="font-display text-sm font-semibold text-slate-100">
                      Conectar Celular ou Device Agora
                    </h2>
                    <p className="mt-1 text-xs leading-relaxed text-slate-400">
                      Monitore seu Android, iPhone ou Mac em tempo real, veja o IP no globo 3D e receba alertas no WhatsApp.
                    </p>
                  </div>

                  <div className="grid grid-cols-1 gap-2">
                    <div>
                      <label htmlFor="side-device-os" className="block text-[11px] font-medium text-slate-300">
                        Sistema e Versão (Android, iPhone ou Mac)
                      </label>
                      <select
                        id="side-device-os"
                        value={deviceOsInput}
                        onChange={(e) => setDeviceOsInput(e.target.value)}
                        className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B0F17] px-2.5 py-2 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
                      >
                        {DEVICE_OS_GROUPS.map((group) => (
                          <optgroup key={group.platform} label={group.platform}>
                            {group.versions.map((ver) => (
                              <option key={ver} value={ver}>
                                {ver}
                              </option>
                            ))}
                          </optgroup>
                        ))}
                      </select>
                    </div>

                    <div>
                      <label htmlFor="side-device-model" className="block text-[11px] font-medium text-slate-300">
                        Modelo / Nome do Aparelho
                      </label>
                      <input
                        id="side-device-model"
                        type="text"
                        value={deviceModelInput}
                        onChange={(e) => setDeviceModelInput(e.target.value)}
                        placeholder="Ex: Galaxy S24, iPhone 16, MacBook"
                        className="mt-1 w-full rounded-lg border border-slate-700 bg-[#0B0F17] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                      />
                    </div>
                  </div>

                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => void handleConnectCurrentDevice()}
                    className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-sky-600 px-3.5 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-sky-500 disabled:opacity-50"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${isScanning ? 'animate-spin' : ''}`} />
                    <span>{isScanning ? 'Analisando Aparelho...' : 'Conectar e Monitorar Este Aparelho'}</span>
                  </button>

                  {/* Quick Pairing Link for Mobile Browser */}
                  <div className="rounded-lg border border-slate-800 bg-[#0B0F17] p-3">
                    <div className="flex items-center justify-between text-[11px] text-slate-300">
                      <span className="font-medium">Parear Celular por Link:</span>
                      <span className="font-mono text-sky-400">{pairCode}</span>
                    </div>
                    <div className="mt-1.5 flex items-center gap-2">
                      <Link2 className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                      <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-slate-400">
                        {typeof window !== 'undefined' ? `${window.location.origin}/?pair=${pairCode}` : `/?pair=${pairCode}`}
                      </span>
                      <button
                        type="button"
                        onClick={async () => {
                          try {
                            const url = `${window.location.origin}/?pair=${pairCode}`;
                            await navigator.clipboard.writeText(url);
                            setCopiedQuickPair(true);
                            setTimeout(() => setCopiedQuickPair(false), 2000);
                          } catch {
                            // Ignored
                          }
                        }}
                        className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[10px] font-medium text-slate-200 hover:bg-slate-800"
                      >
                        {copiedQuickPair ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-400" />
                            <span>Copiado</span>
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" />
                            <span>Copiar</span>
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                </div>

                <div className="space-y-2 border-t border-slate-800 pt-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="text-slate-400">
                      WhatsApp: {whatsappPhone ? `+${whatsappPhone.replace(/\D/g, '')}` : 'Não cadastrado'}
                    </span>
                    <button
                      type="button"
                      onClick={() => navigateToTab('whatsapp')}
                      className="inline-flex items-center gap-1 font-medium text-emerald-400 hover:text-emerald-300"
                    >
                      <MessageSquare className="h-3.5 w-3.5" />
                      <span>Configurar Zap & Scripts</span>
                    </button>
                  </div>
                  <button
                    type="button"
                    onClick={() => navigateToTab('admin')}
                    className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-[#0B0F17] px-3 py-2 text-xs font-medium text-sky-300 transition-colors hover:border-sky-500/60 hover:text-sky-200"
                  >
                    <Lock className="h-3.5 w-3.5" />
                    <span>Abrir Painel Admin & Caderno de Aulas</span>
                  </button>
                </div>
              </div>
            ) : (
              <div className="flex flex-1 flex-col divide-y divide-slate-800">
                {/* Top Half: Monitored Sites, Apps & Mobile Devices */}
                <div className="flex flex-col">
                  <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2.5">
                    <h2 className="font-display text-xs font-semibold tracking-wide text-slate-200">
                      Sites, Apps & Devices ({targets.length})
                    </h2>
                    <button
                      type="button"
                      onClick={() => setSideTab('celular')}
                      className="inline-flex items-center gap-1 text-xs font-medium text-sky-400 hover:text-sky-300 whitespace-nowrap"
                    >
                      <Smartphone className="h-3.5 w-3.5" />
                      <span>+ Conectar Celular</span>
                    </button>
                  </div>

                  <div className="max-h-[195px] divide-y divide-slate-800/70 overflow-y-auto">
                    {targets.length === 0 ? (
                      <div className="p-4 text-center">
                        <Shield className="mx-auto h-5 w-5 text-slate-600" />
                        <p className="mt-1.5 text-xs font-medium text-slate-300">
                          Nenhum alvo monitorado ainda
                        </p>
                        <p className="mt-0.5 text-[11px] text-slate-500">
                          Use a barra dentro do globo ao lado para adicionar um site, API ou device.
                        </p>
                      </div>
                    ) : (
                      targets.map((item) => {
                        const selected = item.id === activeTarget?.id;
                        return (
                          <div
                            key={item.id}
                            className={`flex items-center justify-between gap-2 px-4 py-2.5 transition-colors ${
                              selected ? 'bg-slate-800/60' : 'hover:bg-slate-800/30'
                            }`}
                          >
                            <button
                              type="button"
                              onClick={() => {
                                setActiveTargetId(item.id);
                                setSelectedAttackId(null);
                              }}
                              className="min-w-0 flex-1 text-left"
                            >
                              <div className="flex items-center gap-2">
                                {item.type === 'mobile_device' ? (
                                  <Smartphone className="h-3.5 w-3.5 shrink-0 text-sky-400" />
                                ) : item.type === 'app_api' ? (
                                  <Server className="h-3.5 w-3.5 shrink-0 text-sky-400" />
                                ) : (
                                  <Laptop className="h-3.5 w-3.5 shrink-0 text-sky-400" />
                                )}
                                <span className="truncate text-xs font-semibold text-slate-100">
                                  {item.name}
                                </span>
                              </div>
                              <p className="mt-0.5 truncate font-mono text-[11px] text-slate-400">
                                {item.telemetry?.geo.ip ?? item.url} · {item.telemetry?.geo.country ?? 'Pendente'}
                              </p>
                            </button>

                            <div className="flex shrink-0 items-center gap-1">
                              <button
                                type="button"
                                title="Reescanear alvo"
                                disabled={isScanning}
                                onClick={() => {
                                  if (item.url.startsWith('android-device://')) {
                                    void handleConnectCurrentDevice();
                                    return;
                                  }
                                  void runScan({
                                    existingId: item.id,
                                    name: item.name,
                                    url: item.url.startsWith('dispositivo-movel://') ? '' : item.url,
                                    type: item.type,
                                    stack: item.stack,
                                    deviceModel: item.deviceModel,
                                    deviceOs: item.deviceOs,
                                  });
                                }}
                                className="rounded p-1 text-slate-400 hover:bg-slate-700/60 hover:text-slate-100"
                              >
                                <RefreshCw className="h-3.5 w-3.5" />
                              </button>
                              <button
                                type="button"
                                title="Remover alvo"
                                onClick={() => handleRemoveTarget(item.id)}
                                className="rounded p-1 text-slate-500 hover:bg-red-950/50 hover:text-red-400"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>

                {/* Bottom Half: Live Attack Origins & Explanations */}
                <div className="flex flex-1 flex-col">
                  <div className="border-b border-slate-800 px-4 py-2.5">
                    <h2 className="font-display text-sm font-semibold text-slate-100">
                      Rotas de Ataque no Globo & Explicação
                    </h2>
                  </div>

                  {attacks.length === 0 ? (
                    <div className="flex flex-1 items-center justify-center p-5 text-center text-xs text-slate-500">
                      Ao escanear um link ou device, as linhas no globo 3D mostrarão o servidor hospedado e os países de ataque.
                    </div>
                  ) : (
                    <div className="flex flex-1 flex-col divide-y divide-slate-800">
                      <div className="max-h-[160px] divide-y divide-slate-800/70 overflow-y-auto">
                        {attacks.map((atk) => {
                          const isSelected = atk.id === selectedAttack?.id;
                          return (
                            <button
                              key={atk.id}
                              type="button"
                              onClick={() => setSelectedAttackId(atk.id)}
                              className={`flex w-full items-center justify-between gap-2 px-4 py-2 text-left transition-colors ${
                                isSelected ? 'bg-sky-950/40' : 'hover:bg-slate-800/40'
                              }`}
                            >
                              <div className="min-w-0">
                                <p className="truncate text-xs font-semibold text-slate-100">
                                  {atk.attackType}
                                </p>
                                <p className="truncate text-[11px] text-slate-400">
                                  {atk.originCountry} ({atk.originCode}) → Porta {atk.targetPort}
                                </p>
                              </div>
                              <span
                                className={`shrink-0 text-[11px] font-semibold ${getSeverityTextColor(
                                  atk.severity,
                                )}`}
                              >
                                {getSeverityLabelPt(atk.severity)}
                              </span>
                            </button>
                          );
                        })}
                      </div>

                      {selectedAttack && (
                        <div className="flex-1 space-y-1.5 bg-[#0B0F17]/70 p-3.5 text-xs leading-relaxed">
                          <p className="font-semibold text-amber-300">
                            Como ocorre ({selectedAttack.originCountry}):
                          </p>
                          <p className="text-slate-300">{selectedAttack.explanation}</p>
                          <p className="pt-1 font-semibold text-emerald-300">
                            Mitigação:{' '}
                            <span className="font-normal text-slate-300">{selectedAttack.mitigation}</span>
                          </p>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            )}
          </aside>
        </section>

        {/* Tabbed Deep-Dive Workspace Pulled Directly Below the 3D Globe */}
        <section
          ref={tabSectionRef}
          className="rounded-xl border border-slate-800/90 bg-[#111827] p-5"
        >
          {/* Tab Switcher Strip */}
          <div className="mb-6 flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-4">
            <div className="flex flex-wrap items-center gap-1.5">
              {WORKSPACE_TABS.map((tab) => {
                const isActive = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setActiveTab(tab.id)}
                    className={`rounded-lg px-3.5 py-2 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                      isActive
                        ? 'bg-sky-600 text-white'
                        : 'bg-[#0B0F17] text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                    }`}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>
            {activeTab === 'admin' && (
              <span className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-950/40 px-3 py-1.5 text-xs font-medium text-sky-200">
                <Lock className="h-3.5 w-3.5 text-sky-400" />
                <span>Painel Administrador Ativo</span>
              </span>
            )}
          </div>

          {activeTab === 'ataques' && (
            <div className="space-y-4">
              <div className="border-b border-slate-800 pb-4">
                <h3 className="font-display text-lg font-semibold text-slate-100">
                  Detalhamento Completo de Vetores de Invasão Mapeados
                </h3>
                <p className="mt-1 text-sm text-slate-400">
                  Entenda cada tipo de ataque que pode atingir suas portas abertas ou cabeçalhos ausentes e visualize sua origem no globo 3D acima.
                </p>
              </div>

              {attacks.length === 0 ? (
                <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-8 text-center text-sm text-slate-400">
                  Nenhum ataque mapeado ainda. Escaneie um site ou aplicativo na barra dentro do globo acima para gerar a análise completa.
                </div>
              ) : (
                <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                  {attacks.map((atk) => (
                    <div
                      key={atk.id}
                      onClick={() => setSelectedAttackId(atk.id)}
                      className={`cursor-pointer rounded-xl border p-5 transition-colors ${
                        atk.id === selectedAttack?.id
                          ? 'border-sky-500/70 bg-[#0B0F17]'
                          : 'border-slate-800 bg-[#0B0F17] hover:border-slate-700'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <h4 className="font-display text-sm font-semibold text-slate-100">
                            {atk.attackType}
                          </h4>
                          <p className="mt-1 text-xs text-slate-400">
                            Origem: {atk.originCountry} ({atk.originCode}) · Porta {atk.targetPort} · {atk.protocol}
                          </p>
                        </div>
                        <span className={`text-xs font-semibold ${getSeverityTextColor(atk.severity)}`}>
                          {getSeverityLabelPt(atk.severity)}
                        </span>
                      </div>
                      <p className="mt-3 text-xs leading-relaxed text-slate-300">{atk.explanation}</p>
                      <p className="mt-2.5 text-xs leading-relaxed text-emerald-300">
                        Mitigação: <span className="text-slate-300">{atk.mitigation}</span>
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {activeTab === 'portas' && (
            <PortsAndVulnsPanel target={activeTarget} mode="ports" />
          )}

          {activeTab === 'vulnerabilidades' && (
            <PortsAndVulnsPanel target={activeTarget} mode="vulnerabilities" />
          )}

          {activeTab === 'scripts' && (
            <ScriptsPanel
              scripts={activeTarget?.analysis?.securityScripts ?? []}
              selectedStack={activeTarget?.stack ?? stackInput}
              telemetry={activeTarget?.telemetry}
              onGenerateForStack={handleGenerateScripts}
              isGenerating={isGeneratingScripts}
              error={scriptError}
            />
          )}

          {activeTab === 'whatsapp' && (
            <WhatsAppMobilePanel
              whatsappPhone={whatsappPhone}
              onSavePhone={setWhatsappPhone}
              autoAlertEnabled={autoAlertEnabled}
              onToggleAutoAlert={setAutoAlertEnabled}
              alertLogs={alertLogs}
              activeTarget={activeTarget}
              onSendWhatsAppAlert={handleManualWhatsAppAlert}
              isSendingAlert={isSendingAlert}
              alertError={alertError}
              onRegisterMobileDevice={handleRegisterMobile}
              onRegisterSiteLink={handleRegisterSiteLink}
              isScanningMobile={isScanning}
              onConnectCurrentDevice={handleConnectCurrentDevice}
              pairCode={pairCode}
              onCheckPairedDevice={handleCheckPairedDevice}
              pairedStatusMessage={pairedStatusMessage}
              onGenerateAndroidScripts={handleGenerateAndroidScripts}
            />
          )}

          {activeTab === 'admin' && (
            <AdminAcademyPanel
              monitoredTargets={targets}
              onFocusScanner={focusScannerInsideGlobe}
              onOpenMonitoringTab={(tab) => navigateToTab(tab)}
              onConnectCurrentDevice={handleConnectCurrentDevice}
              onTriggerLockPreview={() => {
                setTrialUnlockToken(null);
                setTrialUnlocked(false);
                setTrialRemainingSec(0);
                setTrialLocked(true);
              }}
              onResetTrial={() => {
                setTrialUnlockToken(null);
                setTrialUnlocked(false);
                setTrialLocked(false);
                setTrialRemainingSec(1200);
                void refreshTrialStatus();
              }}
              onSyncTargetTelemetry={(info) => {
                setTargets((prev) => {
                  const id = info.devicePairCode ? `device-${info.devicePairCode}` : `remed-${info.label}`;
                  const existingIdx = prev.findIndex(
                    (t) =>
                      t.id === id ||
                      t.name.toLowerCase() === info.label.toLowerCase() ||
                      t.telemetry?.normalizedUrl === info.telemetry.normalizedUrl,
                  );
                  const baseTarget: MonitoredTarget = {
                    id: existingIdx >= 0 ? prev[existingIdx].id : id,
                    name: info.label,
                    url: info.telemetry.normalizedUrl,
                    type: info.isDevice ? 'mobile_device' : 'website',
                    stack: info.isDevice ? 'android_adb_termux' : 'nginx',
                    autoMonitor: true,
                    createdAt:
                      existingIdx >= 0 ? prev[existingIdx].createdAt : new Date().toISOString(),
                    lastScanAt: new Date().toISOString(),
                    telemetry: info.telemetry,
                    analysis: existingIdx >= 0 ? prev[existingIdx].analysis : undefined,
                  };
                  if (existingIdx >= 0) {
                    const next = [...prev];
                    next[existingIdx] = baseTarget;
                    return next;
                  }
                  return [baseTarget, ...prev];
                });
              }}
            />
          )}
        </section>

        {/* 4-Column Telemetry Summary Strip */}
        <section className="grid grid-cols-2 divide-y divide-slate-800/80 rounded-xl border border-slate-800/90 bg-[#111827] lg:grid-cols-4 lg:divide-x lg:divide-y-0">
          <div className="p-4">
            <p className="text-xs text-slate-400">IP & País de Hospedagem</p>
            <p className="mt-1 truncate font-display text-base font-semibold text-slate-100">
              {activeTarget?.telemetry
                ? `${activeTarget.telemetry.geo.country} (${activeTarget.telemetry.geo.countryCode})`
                : 'Aguardando alvo'}
            </p>
            <p className="mt-0.5 truncate font-mono text-xs text-slate-400">
              {activeTarget?.telemetry
                ? `${activeTarget.telemetry.geo.ip} · ${activeTarget.telemetry.geo.isp}`
                : 'DNS / GeoIP em tempo real'}
            </p>
          </div>

          <div className="p-4">
            <p className="text-xs text-slate-400">Entrada HTTP/HTTPS & TLS</p>
            <p className="mt-1 font-display text-base font-semibold text-slate-100 tabular-nums">
              {activeTarget?.telemetry
                ? `${activeTarget.telemetry.protocolUsed} · ${
                    activeTarget.telemetry.httpStatus ?? 'Sem resposta'
                  }`
                : 'Não verificado'}
            </p>
            <p className="mt-0.5 font-mono text-xs text-slate-400 tabular-nums">
              {activeTarget?.telemetry?.responseTimeMs !== undefined
                ? `Latência ${activeTarget.telemetry.responseTimeMs} ms · ${
                    activeTarget.telemetry.tls.protocol ?? 'Sem TLS'
                  }`
                : 'Inspeção de cabeçalhos e SSL'}
            </p>
          </div>

          <div className="p-4">
            <p className="text-xs text-slate-400">Portas TCP Abertas</p>
            <p className="mt-1 font-display text-base font-semibold text-slate-100 tabular-nums">
              {activeTarget?.telemetry ? `${openPortsCount} portas respondendo` : '0 verificadas'}
            </p>
            <p className="mt-0.5 truncate font-mono text-xs text-slate-400">
              {activeTarget?.telemetry
                ? activeTarget.telemetry.ports
                    .filter((p) => p.status === 'open')
                    .map((p) => p.port)
                    .join(', ') || 'Nenhuma porta crítica aberta'
                : 'Varredura de 13 portas comuns'}
            </p>
          </div>

          <div className="p-4">
            <p className="text-xs text-slate-400">Postura & Alertas WhatsApp</p>
            <p className="mt-1 font-display text-base font-semibold text-slate-100">
              {activeTarget?.analysis?.riskScoreLabel ?? 'Pronto para analisar'}
            </p>
            <p className="mt-0.5 truncate text-xs text-slate-400">
              {whatsappPhone
                ? `WhatsApp ativo: +${whatsappPhone.replace(/\D/g, '')}`
                : 'Configure seu WhatsApp na aba acima'}
            </p>
          </div>
        </section>
      </main>

      <ScanFloatingWindow
        open={scanFloatOpen}
        isScanning={isScanning}
        scanTargetLabel={scanTargetLabel}
        scanPhase={scanPhase}
        scanError={scanError}
        activeTarget={activeTarget}
        attacks={attacks}
        onClose={() => setScanFloatOpen(false)}
        onSelectAttack={(attackId) => {
          setSelectedAttackId(attackId);
          window.scrollTo({ top: 0, behavior: 'smooth' });
        }}
        onNavigateTab={(tab) => {
          setScanFloatOpen(false);
          navigateToTab(tab);
        }}
      />

      {trialLocked && !trialUnlocked && (
        <TrialLockScreen
          passcodeConfigured={trialPasscodeConfigured}
          onUnlocked={(token) => {
            setTrialUnlockToken(token);
            setTrialUnlocked(true);
            setTrialLocked(false);
            setTrialPasscodeConfigured(true);
            void recordVisitorEvent({
              eventType: 'click',
              targetLabel: 'Tela desbloqueada com senha após degustação',
              activeTab,
            });
          }}
        />
      )}
    </div>
  );
}
