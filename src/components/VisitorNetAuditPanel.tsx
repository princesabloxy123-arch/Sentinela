import { useCallback, useEffect, useState } from 'react';
import {
  Ban,
  ChevronLeft,
  ChevronRight,
  CloudUpload,
  Monitor,
  MousePointerClick,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Trash2,
} from 'lucide-react';
import type { User } from 'firebase/auth';
import {
  FIREBASE_PROJECT_ID,
  listSavedFirestoreCounts,
  signInAdminWithGoogle,
  signOutFirebaseAdmin,
  subscribeFirebaseAuth,
  syncVisitorSessionToFirestore,
} from '../lib/firebase';

export interface VisitorEventItem {
  id: string;
  timestamp: string;
  eventType: 'pageview' | 'click' | 'tab_change' | 'scan' | 'scroll' | 'input' | 'device_connect';
  targetLabel: string;
  activeTab: string;
  xPct: number;
  yPct: number;
  scrollPct: number;
  viewportWidth: number;
  viewportHeight: number;
  routePath: string;
}

export interface VisitorSessionItem {
  sessionId: string;
  deviceLabel: string;
  os: string;
  browser: string;
  platform: string;
  screenResolution: string;
  viewport: string;
  language: string;
  timezone: string;
  connectionType: string;
  detectedIp: string;
  geo?: {
    country?: string;
    countryCode?: string;
    city?: string;
    isp?: string;
  };
  currentTab: string;
  status: 'ativo' | 'inativo' | 'bloqueado';
  firstSeenAt: string;
  lastSeenAt: string;
  actionCount: number;
  events: VisitorEventItem[];
}

interface VisitorNetAuditPanelProps {
  adminToken: string;
  focusedSessionId?: string | null;
  onSessionExpired: () => void;
  onRunTerminalCommand?: (cmd: string) => void;
}

const TAB_NAMES_PT: Record<string, string> = {
  whatsapp: 'Celular & Devices',
  ataques: 'Ataques & Origens',
  portas: 'Portas & Rede',
  vulnerabilidades: 'Vulnerabilidades',
  scripts: 'Scripts Prontos',
  admin: 'Painel Admin',
};

export function VisitorNetAuditPanel({
  adminToken,
  focusedSessionId,
  onSessionExpired,
  onRunTerminalCommand,
}: VisitorNetAuditPanelProps) {
  const [visitors, setVisitors] = useState<VisitorSessionItem[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | undefined>();
  const [selectedSession, setSelectedSession] = useState<VisitorSessionItem | null>(null);

  // Screen activity replay player
  const [frameIndex, setFrameIndex] = useState<number>(0);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [playSpeed, setPlaySpeed] = useState<1 | 2>(1);

  // Firebase Admin Auth + Cloud Sync state
  const [fbUser, setFbUser] = useState<User | null>(null);
  const [fbReady, setFbReady] = useState<boolean>(false);
  const [fbBusy, setFbBusy] = useState<boolean>(false);
  const [fbNotice, setFbNotice] = useState<string | undefined>();
  const [fbCounts, setFbCounts] = useState<{ visitorCount: number; targetCount: number } | null>(null);

  useEffect(() => {
    const unsub = subscribeFirebaseAuth(({ ready, user }) => {
      setFbReady(ready);
      setFbUser(user);
    });
    return unsub;
  }, []);

  useEffect(() => {
    if (!fbReady || !fbUser) {
      setFbCounts(null);
      return;
    }
    void listSavedFirestoreCounts()
      .then((counts) => setFbCounts(counts))
      .catch(() => {
        // Handled cleanly in notice when syncing
      });
  }, [fbReady, fbUser]);

  const fetchVisitorDetail = useCallback(
    async (sessionId: string) => {
      try {
        const res = await fetch(`/api/admin/visitors/${encodeURIComponent(sessionId)}`, {
          headers: { Authorization: `Bearer ${adminToken}` },
        });
        if (res.status === 401) {
          onSessionExpired();
          return;
        }
        const data = (await res.json()) as { visitor?: VisitorSessionItem };
        if (res.ok && data.visitor) {
          setSelectedSession(data.visitor);
          setFrameIndex((prev) =>
            data.visitor!.events.length === 0
              ? 0
              : Math.min(prev, data.visitor!.events.length - 1),
          );
        }
      } catch {
        // Ignore transient detail error
      }
    },
    [adminToken, onSessionExpired],
  );

  const fetchVisitors = useCallback(async () => {
    try {
      const res = await fetch('/api/admin/visitors', {
        headers: { Authorization: `Bearer ${adminToken}` },
      });
      if (res.status === 401) {
        onSessionExpired();
        return;
      }
      const data = (await res.json()) as { visitors?: VisitorSessionItem[]; error?: string };
      if (!res.ok) {
        throw new Error(data.error || 'Erro ao carregar visitantes.');
      }
      const list = data.visitors ?? [];
      setVisitors(list);
      setError(undefined);

      const targetId = focusedSessionId || selectedSession?.sessionId || list[0]?.sessionId;
      if (targetId) {
        await fetchVisitorDetail(targetId);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Falha ao consultar dispositivos visitantes.');
    } finally {
      setLoading(false);
    }
  }, [adminToken, focusedSessionId, selectedSession?.sessionId, fetchVisitorDetail, onSessionExpired]);

  useEffect(() => {
    void fetchVisitors();
    const timer = window.setInterval(() => {
      void fetchVisitors();
    }, 8000);
    return () => window.clearInterval(timer);
  }, [fetchVisitors]);

  useEffect(() => {
    if (focusedSessionId) {
      void fetchVisitorDetail(focusedSessionId);
      setFrameIndex(0);
      setIsPlaying(true);
    }
  }, [focusedSessionId, fetchVisitorDetail]);

  const events = selectedSession?.events ?? [];
  const currentFrame = events[frameIndex] ?? events[0] ?? null;

  useEffect(() => {
    if (!isPlaying || events.length === 0) return;
    const delay = playSpeed === 2 ? 550 : 1100;
    const timer = window.setTimeout(() => {
      if (frameIndex + 1 < events.length) {
        setFrameIndex((i) => i + 1);
      } else {
        setIsPlaying(false);
      }
    }, delay);
    return () => window.clearTimeout(timer);
  }, [isPlaying, frameIndex, events.length, playSpeed]);

  const handleToggleBlock = async (session: VisitorSessionItem) => {
    const nextStatus = session.status === 'bloqueado' ? 'ativo' : 'bloqueado';
    try {
      const res = await fetch(
        `/api/admin/visitors/${encodeURIComponent(session.sessionId)}/status`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${adminToken}`,
          },
          body: JSON.stringify({ status: nextStatus }),
        },
      );
      if (res.status === 401) {
        onSessionExpired();
        return;
      }
      await fetchVisitors();
    } catch {
      setError('Erro ao atualizar status da sessão.');
    }
  };

  const handleClearVisitors = async () => {
    try {
      const res = await fetch('/api/admin/visitors', {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${adminToken}` },
      });
      if (res.status === 401) {
        onSessionExpired();
        return;
      }
      setVisitors([]);
      setSelectedSession(null);
    } catch {
      setError('Erro ao limpar registros.');
    }
  };

  const handleFirebaseSignIn = async () => {
    setFbBusy(true);
    setFbNotice(undefined);
    try {
      const user = await signInAdminWithGoogle();
      setFbNotice(`Conectado ao Firebase como ${user.email}.`);
      const counts = await listSavedFirestoreCounts();
      setFbCounts(counts);
    } catch (err) {
      setFbNotice(err instanceof Error ? err.message : 'Erro no login Google Firebase.');
    } finally {
      setFbBusy(false);
    }
  };

  const handleSyncSelectedToFirestore = async () => {
    if (!selectedSession) return;
    setFbBusy(true);
    setFbNotice(undefined);
    try {
      await syncVisitorSessionToFirestore({
        sessionId: selectedSession.sessionId,
        deviceLabel: selectedSession.deviceLabel,
        os: selectedSession.os,
        browser: selectedSession.browser,
        screenResolution: selectedSession.screenResolution,
        timezone: selectedSession.timezone,
        language: selectedSession.language,
        detectedIp: selectedSession.detectedIp,
        currentTab: selectedSession.currentTab,
        actionCount: selectedSession.actionCount,
        status: selectedSession.status,
        events: selectedSession.events,
      });
      const counts = await listSavedFirestoreCounts();
      setFbCounts(counts);
      setFbNotice(
        `Sessão ${selectedSession.sessionId} e movimentos gravados salvos no Cloud Firestore (${FIREBASE_PROJECT_ID}).`,
      );
    } catch (err) {
      setFbNotice(
        err instanceof Error
          ? err.message
          : 'Erro ao salvar no Firestore. Verifique se você entrou com a conta administradora.',
      );
    } finally {
      setFbBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Header & Firebase Cloud Backup Strip */}
      <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-5 space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <Monitor className="h-5 w-5 text-sky-400" />
              <h4 className="font-display text-base font-semibold text-slate-100">
                Terminal Net · Dispositivos Visitantes & Gravação de Tela (Exclusivo Admin)
              </h4>
            </div>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              Toda pessoa que entra no site tem o aparelho, IP, resolução da tela e cada clique/aba acessada gravados com segurança para auditoria exclusiva sua neste painel.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void fetchVisitors()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#111827] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-sky-500/60"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Atualizar ({visitors.length})</span>
            </button>

            {onRunTerminalCommand && (
              <button
                type="button"
                onClick={() => onRunTerminalCommand('visitantes')}
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-950/30 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-950/50"
              >
                <span>Ver no Terminal CLI</span>
              </button>
            )}

            {visitors.length > 0 && (
              <button
                type="button"
                onClick={() => void handleClearVisitors()}
                className="inline-flex items-center gap-1 rounded-lg border border-red-500/30 bg-red-950/25 px-3 py-1.5 text-xs text-red-300 hover:bg-red-950/40"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>Limpar</span>
              </button>
            )}
          </div>
        </div>

        {/* Firebase Auth / Firestore Backup Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#111827] px-3.5 py-2.5 text-xs">
          <div className="flex items-center gap-2">
            <CloudUpload className="h-4 w-4 text-sky-400" />
            <span className="text-slate-300">
              {fbUser ? (
                <>
                  Backup Nuvem Firebase ativo (<strong className="text-sky-300">{fbUser.email}</strong>)
                  {fbCounts ? ` · ${fbCounts.visitorCount} sessões salvas no Firestore` : ''}
                </>
              ) : (
                'Conecte sua conta Google Admin para salvar os registros de visitantes permanentemente no Firestore.'
              )}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {fbUser ? (
              <>
                {selectedSession && (
                  <button
                    type="button"
                    disabled={fbBusy}
                    onClick={() => void handleSyncSelectedToFirestore()}
                    className="rounded-md bg-sky-600 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
                  >
                    {fbBusy ? 'Salvando...' : 'Gravar Visitante no Firestore'}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => void signOutFirebaseAdmin()}
                  className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-[11px] text-slate-300 hover:text-white"
                >
                  Desconectar Firebase
                </button>
              </>
            ) : (
              <button
                type="button"
                disabled={fbBusy}
                onClick={() => void handleFirebaseSignIn()}
                className="rounded-md bg-sky-600 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
              >
                {fbBusy ? 'Conectando...' : 'Conectar Conta Google (Firestore)'}
              </button>
            )}
          </div>
        </div>

        {fbNotice && (
          <p className="rounded-lg border border-sky-500/35 bg-sky-950/25 px-3 py-2 text-xs text-sky-200">
            {fbNotice}
          </p>
        )}

        {error && (
          <p className="rounded-lg border border-red-500/40 bg-red-950/30 px-3 py-2 text-xs text-red-200">
            {error}
          </p>
        )}
      </div>

      {/* Main Split: Left Visitor List + Right Screen Recording Replay */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Visitor Devices List */}
        <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-4 xl:col-span-5 space-y-3">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
            <h5 className="font-display text-sm font-semibold text-slate-100">
              Dispositivos que Entraram ({visitors.length})
            </h5>
            <span className="text-[11px] text-slate-400">Clique para ver a tela gravada</span>
          </div>

          {visitors.length === 0 ? (
            <div className="rounded-lg border border-slate-800 bg-[#111827] p-6 text-center text-xs text-slate-400">
              Nenhum acesso registrado ainda. Navegue ou abra o site em outro celular para vê-lo aparecer aqui imediatamente.
            </div>
          ) : (
            <div className="max-h-[490px] space-y-2 overflow-y-auto pr-1">
              {visitors.map((v) => {
                const selected = v.sessionId === selectedSession?.sessionId;
                const isMobile = /android|ios|iphone|ipad/i.test(v.os);
                return (
                  <div
                    key={v.sessionId}
                    className={`rounded-lg border p-3 transition-colors ${
                      selected
                        ? 'border-sky-500/70 bg-sky-950/25'
                        : 'border-slate-800 bg-[#111827] hover:border-slate-700'
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => {
                        void fetchVisitorDetail(v.sessionId);
                        setFrameIndex(0);
                        setIsPlaying(false);
                      }}
                      className="w-full text-left"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          {isMobile ? (
                            <Smartphone className="h-4 w-4 shrink-0 text-sky-400" />
                          ) : (
                            <Monitor className="h-4 w-4 shrink-0 text-sky-400" />
                          )}
                          <div className="min-w-0">
                            <p className="truncate text-xs font-semibold text-slate-100">
                              {v.deviceLabel}
                            </p>
                            <p className="truncate font-mono text-[10px] text-sky-300">
                              {v.sessionId} · IP {v.detectedIp}
                            </p>
                          </div>
                        </div>

                        <span
                          className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                            v.status === 'bloqueado'
                              ? 'bg-red-950/60 text-red-300 border border-red-500/40'
                              : 'bg-emerald-950/50 text-emerald-300 border border-emerald-500/30'
                          }`}
                        >
                          {v.status === 'bloqueado' ? 'BLOQUEADO' : 'GRAVADO'}
                        </span>
                      </div>

                      <div className="mt-2 grid grid-cols-2 gap-x-2 gap-y-1 text-[11px] text-slate-400">
                        <span className="truncate">
                          Tela: <strong className="text-slate-200">{v.screenResolution}</strong>
                        </span>
                        <span className="truncate">
                          Ações: <strong className="text-emerald-300">{v.actionCount}</strong>
                        </span>
                        <span className="truncate">
                          Aba: <strong className="text-slate-200">{TAB_NAMES_PT[v.currentTab] ?? v.currentTab}</strong>
                        </span>
                        <span className="truncate">
                          {v.geo?.country ?? 'Local'} · {new Date(v.lastSeenAt).toLocaleTimeString('pt-BR')}
                        </span>
                      </div>
                    </button>

                    <div className="mt-2.5 flex items-center justify-between border-t border-slate-800/80 pt-2">
                      <button
                        type="button"
                        onClick={() => {
                          void fetchVisitorDetail(v.sessionId);
                          setFrameIndex(0);
                          setIsPlaying(true);
                        }}
                        className="inline-flex items-center gap-1 text-[11px] font-medium text-sky-400 hover:text-sky-300"
                      >
                        <Play className="h-3 w-3" />
                        <span>Reproduzir Tela</span>
                      </button>

                      <button
                        type="button"
                        onClick={() => void handleToggleBlock(v)}
                        className={`inline-flex items-center gap-1 text-[11px] font-medium ${
                          v.status === 'bloqueado'
                            ? 'text-emerald-400 hover:text-emerald-300'
                            : 'text-red-400 hover:text-red-300'
                        }`}
                      >
                        {v.status === 'bloqueado' ? (
                          <>
                            <ShieldCheck className="h-3 w-3" />
                            <span>Liberar</span>
                          </>
                        ) : (
                          <>
                            <Ban className="h-3 w-3" />
                            <span>Bloquear</span>
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Right: Visual Screen Activity Replay in Terminal Net */}
        <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-4 xl:col-span-7 space-y-4">
          {!selectedSession ? (
            <div className="flex h-full min-h-[360px] flex-col items-center justify-center text-center text-xs text-slate-400">
              <ShieldAlert className="mb-2 h-6 w-6 text-slate-600" />
              <p>Selecione um visitante à esquerda para ver exatamente o que ele mexeu e reproduzir a tela no Terminal Net.</p>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                <div>
                  <h5 className="font-display text-sm font-semibold text-slate-100">
                    Tela Gravada no Terminal Net — {selectedSession.deviceLabel}
                  </h5>
                  <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                    ID: {selectedSession.sessionId} · IP: {selectedSession.detectedIp} · Idioma: {selectedSession.language} · Conexão: {selectedSession.connectionType}
                  </p>
                </div>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={events.length === 0}
                    onClick={() => {
                      if (!isPlaying && frameIndex >= events.length - 1) {
                        setFrameIndex(0);
                      }
                      setIsPlaying((p) => !p);
                    }}
                    className="inline-flex items-center gap-1 rounded-lg bg-sky-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-40"
                  >
                    {isPlaying ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                    <span>{isPlaying ? 'Pausar' : 'Reproduzir Tela'}</span>
                  </button>
                  <button
                    type="button"
                    disabled={events.length === 0}
                    onClick={() => {
                      setFrameIndex(0);
                      setIsPlaying(true);
                    }}
                    className="rounded-lg border border-slate-700 bg-[#111827] p-1.5 text-slate-300 hover:text-white disabled:opacity-40"
                    title="Reiniciar gravação"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => setPlaySpeed((s) => (s === 1 ? 2 : 1))}
                    className="rounded-lg border border-slate-700 bg-[#111827] px-2.5 py-1.5 font-mono text-[11px] text-sky-300"
                  >
                    {playSpeed}x
                  </button>
                </div>
              </div>

              {/* Screen Wireframe Replay Canvas */}
              <div className="overflow-hidden rounded-xl border border-slate-700 bg-[#05070C]">
                <div className="flex items-center justify-between border-b border-slate-800 bg-[#0F1624] px-3.5 py-2 font-mono text-[10px] text-slate-400">
                  <span>
                    Viewport Visitante: {currentFrame ? `${currentFrame.viewportWidth}x${currentFrame.viewportHeight}` : selectedSession.viewport}
                  </span>
                  <span className="text-emerald-300">
                    Frame {events.length ? frameIndex + 1 : 0}/{events.length} · Scroll {currentFrame?.scrollPct ?? 0}%
                  </span>
                </div>

                {/* Simulated Screen Layout with Live Cursor & Active Tab */}
                <div className="relative h-[240px] w-full overflow-hidden bg-[#080D17] p-3">
                  {/* Mock Header Bar inside Replay */}
                  <div className="flex items-center justify-between rounded border border-slate-800 bg-[#0B0F17] px-2.5 py-1.5 text-[9px] text-slate-400">
                    <span className="font-semibold text-sky-300">SentinelaWeb</span>
                    <div className="flex items-center gap-1.5">
                      {(['whatsapp', 'ataques', 'portas', 'scripts', 'admin'] as const).map((tabKey) => (
                        <span
                          key={tabKey}
                          className={`rounded px-1.5 py-0.5 ${
                            currentFrame?.activeTab === tabKey
                              ? 'bg-sky-600 text-white font-semibold'
                              : 'bg-slate-900 text-slate-500'
                          }`}
                        >
                          {TAB_NAMES_PT[tabKey] ?? tabKey}
                        </span>
                      ))}
                    </div>
                  </div>

                  {/* Mock Hero Globe + Side Card Layout */}
                  <div className="mt-2 grid h-[120px] grid-cols-12 gap-2">
                    <div className="col-span-8 flex flex-col items-center justify-center rounded border border-slate-800/80 bg-[#0B1220] p-2">
                      <div className="h-14 w-14 rounded-full border border-sky-500/40 bg-sky-500/10 flex items-center justify-center text-[9px] text-sky-300">
                        Globo 3D
                      </div>
                      <span className="mt-1.5 text-[9px] text-slate-500">
                        {currentFrame?.eventType === 'scan'
                          ? 'Executando Varredura'
                          : 'Monitoramento Global'}
                      </span>
                    </div>
                    <div className="col-span-4 rounded border border-slate-800/80 bg-[#0F172A] p-2 text-[9px] text-slate-400">
                      <p className="font-semibold text-slate-300">Aba Ativa</p>
                      <p className="mt-1 text-sky-300">
                        {TAB_NAMES_PT[currentFrame?.activeTab || selectedSession.currentTab] ??
                          selectedSession.currentTab}
                      </p>
                      <p className="mt-2 text-[8px] text-slate-500">
                        {currentFrame?.eventType === 'device_connect'
                          ? 'Pareando Device...'
                          : 'Telemetria Ativa'}
                      </p>
                    </div>
                  </div>

                  {/* Mock Bottom Section */}
                  <div className="mt-2 rounded border border-slate-800/80 bg-[#0F172A] px-2.5 py-2 text-[9px] text-slate-400">
                    Ação capturada:{' '}
                    <span className="font-mono text-amber-200">
                      {currentFrame?.targetLabel || 'Sessão iniciada'}
                    </span>
                  </div>

                  {/* Scroll Position Indicator Rail */}
                  <div className="absolute top-2 right-1 bottom-2 w-1 rounded-full bg-slate-800">
                    <div
                      className="w-full rounded-full bg-sky-500 transition-all duration-300"
                      style={{
                        height: '24px',
                        transform: `translateY(${Math.round(((currentFrame?.scrollPct ?? 0) / 100) * 185)}px)`,
                      }}
                    />
                  </div>

                  {/* Replay Cursor + Click Ripple */}
                  {currentFrame && (
                    <div
                      className="pointer-events-none absolute -translate-x-1/2 -translate-y-1/2 transition-all duration-300"
                      style={{
                        left: `${Math.max(4, Math.min(96, currentFrame.xPct))}%`,
                        top: `${Math.max(8, Math.min(92, currentFrame.yPct))}%`,
                      }}
                    >
                      <span className="absolute -inset-2 animate-ping rounded-full bg-amber-400/35" />
                      <div className="relative flex h-5 w-5 items-center justify-center rounded-full border border-amber-300 bg-amber-500/30 shadow">
                        <MousePointerClick className="h-3 w-3 text-amber-200" />
                      </div>
                    </div>
                  )}
                </div>

                {/* Scrubber Footer */}
                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 bg-[#0B111E] px-3.5 py-2 text-[11px]">
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      disabled={frameIndex === 0}
                      onClick={() => {
                        setIsPlaying(false);
                        setFrameIndex((i) => Math.max(0, i - 1));
                      }}
                      className="inline-flex items-center gap-0.5 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-200 disabled:opacity-40"
                    >
                      <ChevronLeft className="h-3 w-3" />
                      <span>Anterior</span>
                    </button>
                    <button
                      type="button"
                      disabled={frameIndex >= events.length - 1}
                      onClick={() => {
                        setIsPlaying(false);
                        setFrameIndex((i) => Math.min(events.length - 1, i + 1));
                      }}
                      className="inline-flex items-center gap-0.5 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-slate-200 disabled:opacity-40"
                    >
                      <span>Próximo</span>
                      <ChevronRight className="h-3 w-3" />
                    </button>
                  </div>

                  <span className="truncate font-mono text-sky-300">
                    {currentFrame
                      ? `${new Date(currentFrame.timestamp).toLocaleTimeString('pt-BR')} · (${currentFrame.eventType})`
                      : 'Sem eventos'}
                  </span>
                </div>
              </div>

              {/* Chronological Log of Everything the Visitor Touched */}
              <div>
                <p className="mb-2 text-xs font-semibold text-slate-200">
                  Tudo o que esta pessoa mexeu no site ({events.length} registros):
                </p>
                <div className="max-h-[190px] space-y-1.5 overflow-y-auto pr-1">
                  {events.map((ev, idx) => (
                    <button
                      key={ev.id}
                      type="button"
                      onClick={() => {
                        setIsPlaying(false);
                        setFrameIndex(idx);
                      }}
                      className={`flex w-full items-center justify-between gap-2 rounded-lg border px-3 py-2 text-left text-[11px] transition-colors ${
                        idx === frameIndex
                          ? 'border-sky-500/60 bg-sky-950/35 text-slate-100'
                          : 'border-slate-800 bg-[#111827] text-slate-300 hover:border-slate-700'
                      }`}
                    >
                      <div className="min-w-0 flex-1">
                        <span className="font-mono text-[10px] text-amber-300 mr-2">
                          [{ev.eventType}]
                        </span>
                        <span className="truncate">{ev.targetLabel}</span>
                      </div>
                      <span className="shrink-0 font-mono text-[10px] text-slate-400">
                        {TAB_NAMES_PT[ev.activeTab] ?? ev.activeTab} ·{' '}
                        {new Date(ev.timestamp).toLocaleTimeString('pt-BR')}
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
