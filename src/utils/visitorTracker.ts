export type VisitorEventType =
  | 'pageview'
  | 'click'
  | 'tab_change'
  | 'scan'
  | 'scroll'
  | 'input'
  | 'device_connect';

const SESSION_STORAGE_KEY = 'sentinela_visitor_sid_v1';

export function getOrCreateVisitorSessionId(): string {
  try {
    const existing = sessionStorage.getItem(SESSION_STORAGE_KEY);
    if (existing && /^[a-zA-Z0-9_-]{4,64}$/.test(existing)) {
      return existing;
    }
    const rand = Math.random().toString(36).slice(2, 6).toUpperCase();
    const created = `VIS-${Date.now().toString(36).toUpperCase()}-${rand}`;
    sessionStorage.setItem(SESSION_STORAGE_KEY, created);
    return created;
  } catch {
    return `VIS-${Date.now().toString(36).toUpperCase()}`;
  }
}

export function detectVisitorDeviceInfo() {
  const ua = navigator.userAgent || '';
  const nav = navigator as Navigator & {
    connection?: { effectiveType?: string; type?: string };
    deviceMemory?: number;
  };

  let os = 'Sistema Web';
  if (/android/i.test(ua)) {
    const m = ua.match(/Android\s*([0-9.]+)/i);
    os = m ? `Android ${m[1]}` : 'Android';
  } else if (/iphone|ipad|ipod/i.test(ua)) {
    const m = ua.match(/OS\s*([0-9_]+)/i);
    os = m ? `iOS ${m[1].replace(/_/g, '.')}` : 'iOS (iPhone/iPad)';
  } else if (/mac os x|macintosh/i.test(ua)) {
    os = 'macOS';
  } else if (/windows nt/i.test(ua)) {
    os = 'Windows';
  } else if (/linux/i.test(ua)) {
    os = 'Linux';
  }

  let browser = 'Navegador';
  if (/edg\//i.test(ua)) browser = 'Edge';
  else if (/opr\//i.test(ua)) browser = 'Opera';
  else if (/chrome\//i.test(ua) && !/edg/i.test(ua)) browser = 'Chrome';
  else if (/firefox\//i.test(ua)) browser = 'Firefox';
  else if (/safari\//i.test(ua) && !/chrome/i.test(ua)) browser = 'Safari';

  const screenResolution = `${window.screen.width}x${window.screen.height}`;
  const viewport = `${window.innerWidth}x${window.innerHeight}`;
  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'America/Sao_Paulo';
  const connectionType = nav.connection?.type || nav.connection?.effectiveType || 'desconhecida';

  return {
    sessionId: getOrCreateVisitorSessionId(),
    deviceLabel: `${os} · ${browser}`,
    os,
    browser,
    platform: navigator.platform || 'Web',
    screenResolution,
    viewport,
    language: navigator.language || 'pt-BR',
    timezone,
    connectionType,
    hardwareConcurrency: navigator.hardwareConcurrency || undefined,
    deviceMemoryGb: nav.deviceMemory || undefined,
    touchPoints: navigator.maxTouchPoints || 0,
    isSecureContext: window.isSecureContext,
  };
}

export async function registerVisitorSession(currentTab: string): Promise<string> {
  const info = detectVisitorDeviceInfo();
  try {
    await fetch('/api/visitor/session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...info, currentTab }),
    });
  } catch {
    // Graceful no-op in static-only Firebase Hosting environments
  }
  return info.sessionId;
}

export async function recordVisitorEvent(params: {
  eventType: VisitorEventType;
  targetLabel: string;
  activeTab: string;
  xPct?: number;
  yPct?: number;
}): Promise<void> {
  const sessionId = getOrCreateVisitorSessionId();
  const docHeight = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
  const scrollPct = Math.max(0, Math.min(100, Math.round((window.scrollY / docHeight) * 1000) / 10));

  try {
    await fetch('/api/visitor/event', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sessionId,
        eventType: params.eventType,
        targetLabel: params.targetLabel.slice(0, 160),
        activeTab: params.activeTab,
        xPct: params.xPct ?? 50,
        yPct: params.yPct ?? 50,
        scrollPct,
        viewportWidth: window.innerWidth,
        viewportHeight: window.innerHeight,
        routePath: window.location.pathname || '/',
      }),
    });
  } catch {
    // Graceful no-op when offline or static-only
  }
}
