import type {
  AttackVector,
  GeoLocationInfo,
  HeaderCheckResult,
  NetworkTelemetry,
  OpenPortExplanation,
  PortScanResult,
  SecurityAnalysis,
  SecurityScript,
  SeverityLevel,
  StackOption,
  TargetType,
  VulnerabilityFinding,
} from '../types/security.ts';

const GLOBAL_ORIGINS: Array<{ country: string; code: string; lat: number; lon: number }> = [
  { country: 'Estados Unidos', code: 'US', lat: 39.04, lon: -77.48 },
  { country: 'Holanda', code: 'NL', lat: 52.36, lon: 4.9 },
  { country: 'Alemanha', code: 'DE', lat: 50.11, lon: 8.68 },
  { country: 'Brasil', code: 'BR', lat: -23.55, lon: -46.63 },
  { country: 'Singapura', code: 'SG', lat: 1.35, lon: 103.81 },
  { country: 'Reino Unido', code: 'GB', lat: 51.5, lon: -0.12 },
];

const DEFAULT_HEADER_DEFS: Array<{
  label: string;
  purpose: string;
  severityIfMissing: SeverityLevel;
}> = [
  {
    label: 'Strict-Transport-Security (HSTS)',
    purpose: 'Força navegadores e apps a usarem apenas HTTPS, bloqueando downgrade para HTTP.',
    severityIfMissing: 'alta',
  },
  {
    label: 'Content-Security-Policy (CSP)',
    purpose: 'Bloqueia scripts maliciosos injetados (XSS) e conexões não autorizadas.',
    severityIfMissing: 'critica',
  },
  {
    label: 'X-Frame-Options',
    purpose: 'Impede que seu site seja carregado dentro de iframes ocultos (Clickjacking).',
    severityIfMissing: 'media',
  },
  {
    label: 'X-Content-Type-Options',
    purpose: 'Evita que o navegador interprete arquivos enviados como scripts executáveis.',
    severityIfMissing: 'media',
  },
  {
    label: 'Referrer-Policy',
    purpose: 'Protege tokens e URLs sensíveis para que não vazem ao clicar em links externos.',
    severityIfMissing: 'baixa',
  },
  {
    label: 'Permissions-Policy',
    purpose: 'Restringe acesso a câmera, microfone, geolocalização e sensores do celular.',
    severityIfMissing: 'baixa',
  },
];

function isPrivateHostnameOrIp(host: string): boolean {
  const lower = host.toLowerCase();
  if (
    !lower ||
    lower === 'localhost' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower.endsWith('.localhost') ||
    lower === '::1' ||
    lower === '::'
  ) {
    return true;
  }
  const m = lower.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const a = Number(m[1]);
    const b = Number(m[2]);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

export function buildStackScriptsFromTelemetry(
  telemetry: NetworkTelemetry,
  stack: StackOption,
): SecurityScript[] {
  const host = telemetry.hostname || 'seusite.com.br';
  const missingHeaders = telemetry.headers.filter((h) => !h.present).map((h) => h.name);
  const openCriticalPorts = telemetry.ports
    .filter((p) => p.status === 'open' && p.port !== 80 && p.port !== 443)
    .map((p) => p.port);
  const ufwRules =
    openCriticalPorts.length > 0
      ? openCriticalPorts.map((p) => `sudo ufw deny ${p}/tcp`).join('\n')
      : 'sudo ufw deny 23/tcp\nsudo ufw deny 3306/tcp\nsudo ufw deny 5432/tcp\nsudo ufw deny 6379/tcp';

  const headerNote =
    missingHeaders.length > 0
      ? missingHeaders.join(', ')
      : 'manter cabeçalhos de segurança reforçados';

  if (stack === 'nginx') {
    return [
      {
        id: 'scr-nginx-headers',
        title: 'Hardening de Cabeçalhos & Ocultação de Versão (Nginx)',
        filename: 'sentinela-nginx.conf',
        language: 'nginx',
        stack: 'Nginx',
        description: `Corrige os cabeçalhos recomendados para ${host}: ${headerNote}.`,
        code: `server {
    listen 443 ssl http2;
    server_name ${host};

    server_tokens off;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'self';" always;
    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
}`,
      },
      {
        id: 'scr-nginx-ratelimit',
        title: 'Proteção contra Força Bruta & DDoS (Rate Limit Nginx)',
        filename: 'sentinela-ratelimit.conf',
        language: 'nginx',
        stack: 'Nginx',
        description: 'Limita requisições por IP para conter varreduras e abusos HTTP.',
        code: `limit_req_zone $binary_remote_addr zone=sentinela_limit:10m rate=10r/s;

location / {
    limit_req zone=sentinela_limit burst=20 nodelay;
    limit_req_status 429;
}`,
      },
    ];
  }

  if (stack === 'apache') {
    return [
      {
        id: 'scr-apache-htaccess',
        title: 'Cabeçalhos de Proteção e Bloqueio HTTPS (.htaccess)',
        filename: '.htaccess',
        language: 'apache',
        stack: 'Apache',
        description: `Força HTTPS e aplica cabeçalhos defensivos em ${host}.`,
        code: `<IfModule mod_rewrite.c>
  RewriteEngine On
  RewriteCond %{HTTPS} off
  RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]
</IfModule>

<IfModule mod_headers.c>
  Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
  Header always set X-Frame-Options "SAMEORIGIN"
  Header always set X-Content-Type-Options "nosniff"
  Header always set Referrer-Policy "strict-origin-when-cross-origin"
  Header always unset X-Powered-By
</IfModule>`,
      },
    ];
  }

  if (stack === 'firewall_ufw') {
    return [
      {
        id: 'scr-ufw-close',
        title: 'Fechamento de Portas Expostas (Firewall UFW)',
        filename: 'blindar-ufw.sh',
        language: 'bash',
        stack: 'Firewall UFW',
        description: `Bloqueia portas sensíveis detectadas ou de alto risco em ${host}.`,
        code: `#!/usr/bin/env bash
set -euo pipefail

sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
${ufwRules}
sudo ufw --force enable
sudo ufw status verbose`,
      },
    ];
  }

  if (stack === 'frontend_csp') {
    return [
      {
        id: 'scr-csp-meta',
        title: 'Meta Tags Defensivas CSP & Referrer (HTML/React)',
        filename: 'seguranca-head.html',
        language: 'html',
        stack: 'Frontend CSP',
        description: `Protege o frontend de ${host} contra XSS e vazamento de URL.`,
        code: `<meta http-equiv="Content-Security-Policy" content="default-src 'self' https:; script-src 'self' https:; style-src 'self' 'unsafe-inline' https:; img-src 'self' data: https:; object-src 'none';" />
<meta http-equiv="X-Content-Type-Options" content="nosniff" />
<meta name="referrer" content="strict-origin-when-cross-origin" />`,
      },
    ];
  }

  if (stack === 'android_mobile' || stack === 'android_adb_termux') {
    return [
      {
        id: 'scr-android-adb',
        title: 'Comandos de Blindagem Android (ADB & Rede Segura)',
        filename: 'blindar-android.sh',
        language: 'bash',
        stack: 'Android / ADB / Termux',
        description: 'Desativa depuração Wi-Fi exposta (porta 5555) e força DNS privado.',
        code: `# Desligar ADB por Wi-Fi (porta 5555)
adb usb
adb disconnect

# Ativar DNS privado (DoT) no Android
adb shell settings put global private_dns_mode hostname
adb shell settings put global private_dns_specifier dns.quad9.net

# Verificar portas em escuta no Termux
ss -tulpn || netstat -tulpn`,
      },
      {
        id: 'scr-android-xml',
        title: 'Bloqueio de HTTP sem Criptografia (Android XML)',
        filename: 'network_security_config.xml',
        language: 'xml',
        stack: 'Android / iOS',
        description: 'Impede que o app envie dados em texto claro fora de HTTPS.',
        code: `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors>
      <certificates src="system" />
    </trust-anchors>
  </base-config>
</network-security-config>`,
      },
    ];
  }

  return [
    {
      id: 'scr-node-headers',
      title: 'Middleware de Cabeçalhos & Rate Limit (Node.js / Express)',
      filename: 'sentinela-security.ts',
      language: 'typescript',
      stack: 'Node.js / Express',
      description: `Aplica proteção HTTP completa para ${host} (${headerNote}).`,
      code: `import type { Request, Response, NextFunction } from 'express';

const hitsByIp = new Map<string, { count: number; resetAt: number }>();

export function sentinelaSecurityMiddleware(req: Request, res: Response, next: NextFunction) {
  res.removeHeader('X-Powered-By');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');

  const ip = req.ip || 'unknown';
  const now = Date.now();
  const entry = hitsByIp.get(ip);
  if (!entry || entry.resetAt < now) {
    hitsByIp.set(ip, { count: 1, resetAt: now + 60_000 });
  } else {
    entry.count += 1;
    if (entry.count > 120) {
      res.status(429).json({ error: 'Limite de requisições excedido.' });
      return;
    }
  }
  next();
}`,
    },
    {
      id: 'scr-node-ufw',
      title: 'Fechar Portas Sensíveis no Servidor Linux (UFW)',
      filename: 'firewall-servidor.sh',
      language: 'bash',
      stack: 'Linux / UFW',
      description: 'Garante que apenas 80/443 respondam na internet pública.',
      code: `sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
${ufwRules}
sudo ufw --force enable
sudo ufw status`,
    },
  ];
}

export function buildSecurityAnalysisFromTelemetry(
  telemetry: NetworkTelemetry,
  targetType: TargetType,
  stack: StackOption,
  opts?: { browserOnly?: boolean },
): SecurityAnalysis {
  const openPorts = telemetry.ports.filter((p) => p.status === 'open');
  const openCritical = openPorts.filter((p) => p.riskLevel === 'critica' || p.riskLevel === 'alta');
  const missingHeaders = telemetry.headers.filter((h) => !h.present);
  const missingCriticalHeader = missingHeaders.some((h) => h.severityIfMissing === 'critica');

  let riskScoreLabel: SecurityAnalysis['riskScoreLabel'] = 'Seguro';
  if (openCritical.length > 0 || (!telemetry.tls.enabled && telemetry.protocolUsed !== 'MOBILE')) {
    riskScoreLabel = 'Crítico';
  } else if (missingCriticalHeader || missingHeaders.length >= 3) {
    riskScoreLabel = 'Exposto';
  } else if (missingHeaders.length > 0 || openPorts.some((p) => p.port === 80)) {
    riskScoreLabel = 'Atenção';
  }

  const locationStr = [telemetry.geo.city, telemetry.geo.country].filter(Boolean).join(', ') || 'região externa';
  const modeNote = opts?.browserOnly
    ? ' (análise DNS/GeoIP realizada diretamente no navegador; para varredura direta de portas TCP e cabeçalhos HTTP, execute com o servidor Node.js ativo).'
    : '';

  const summary = `O alvo ${telemetry.hostname} resolveu para ${telemetry.ipAddresses[0] || 'IP público'} hospedado em ${locationStr} (${telemetry.geo.isp}). ${
    openPorts.length > 0
      ? `Foram identificadas ${openPorts.length} porta(s) aberta(s): ${openPorts.map((p) => p.port).join(', ')}.`
      : 'Nenhuma porta crítica respondeu nesta verificação.'
  } ${
    missingHeaders.length > 0
      ? `${missingHeaders.length} cabeçalho(s) de proteção ainda podem ser reforçados.`
      : 'Os principais cabeçalhos de proteção estão ativos.'
  }${modeNote}`;

  const portsForExplanation =
    openPorts.length > 0
      ? openPorts
      : telemetry.ports.filter((p) => p.port === 443 || p.port === 80).slice(0, 2);

  const openPortExplanations: OpenPortExplanation[] = portsForExplanation.map((p) => ({
    port: p.port,
    service: p.service,
    whyOpen:
      p.port === 443
        ? 'Necessária para entregar o site/API com criptografia HTTPS (TLS).'
        : p.port === 80
        ? 'Mantida aberta para redirecionar visitantes HTTP para HTTPS.'
        : `Serviço "${p.service}" configurado para aceitar conexões externas nesta porta.`,
    hackerMethod:
      p.port === 443
        ? 'Tentativas automatizadas de força bruta em rotas de login, varredura de API e envio massivo de requisições.'
        : p.port === 80
        ? 'Interceptação de tráfego sem criptografia caso o redirecionamento para HTTPS falhe.'
        : 'Robôs na internet testam senhas padrão, falhas antigas e conexões sem autenticação.',
    howToProtect:
      p.port === 443
        ? 'Mantenha TLS 1.2/1.3, rate limit ativo, CSP/HSTS e firewall de aplicação (WAF).'
        : p.port === 80
        ? 'Configure redirecionamento 301 obrigatório para HTTPS e cabeçalho HSTS.'
        : `Feche a porta ${p.port} no firewall (UFW/Security Group) ou restrinja por VPN / lista de IPs.`,
    riskLevel: p.riskLevel,
  }));

  const targetPortsForVectors =
    openPorts.length > 0 ? openPorts.map((p) => p.port) : telemetry.protocolUsed === 'HTTPS' ? [443, 80] : [80, 443];

  const attackVectors: AttackVector[] = GLOBAL_ORIGINS.slice(0, 5).map((origin, idx) => {
    const tPort = targetPortsForVectors[idx % targetPortsForVectors.length];
    const isCritical = tPort !== 443 && tPort !== 80;
    const labels = [
      'Varredura de Portas & Reconhecimento',
      'Tentativa de Força Bruta HTTP',
      'Sonda Automatizada de Vulnerabilidades',
      'Injeção de Scripts / Teste XSS',
      'Coleta de Cabeçalhos & Fingerprinting',
    ];
    return {
      id: `atk-local-${idx + 1}`,
      attackType: labels[idx % labels.length],
      originCountry: origin.country,
      originCode: origin.code,
      originLat: origin.lat,
      originLon: origin.lon,
      targetPort: tPort,
      protocol: tPort === 443 ? 'HTTPS' : tPort === 80 ? 'HTTP' : 'TCP',
      severity: isCritical ? 'critica' : idx === 1 ? 'alta' : idx === 2 ? 'media' : 'baixa',
      packetsPerSec: 180 + idx * 95,
      status: isCritical ? 'alerta_ativo' : idx % 2 === 0 ? 'bloqueado' : 'em_observacao',
      explanation: `Tráfego automatizado típico de varredura na porta ${tPort} (${targetType === 'mobile_device' ? 'dispositivo' : 'serviço web'}).`,
      mitigation:
        tPort === 443 || tPort === 80
          ? 'Ative rate limiting, WAF e cabeçalhos HSTS/CSP.'
          : `Feche a porta ${tPort} no firewall e permita acesso apenas via VPN.`,
    };
  });

  const vulnerabilities: VulnerabilityFinding[] = [];
  if (!telemetry.tls.enabled && telemetry.protocolUsed !== 'MOBILE') {
    vulnerabilities.push({
      id: 'vul-tls',
      title: 'Conexão sem TLS/HTTPS ativo',
      severity: 'critica',
      category: 'Criptografia',
      description: 'O alvo não apresentou certificado TLS válido na verificação.',
      recommendation: 'Instale um certificado SSL/TLS (Let’s Encrypt / Cloudflare) e force HTTPS.',
    });
  }
  for (const h of missingHeaders.slice(0, 4)) {
    vulnerabilities.push({
      id: `vul-hdr-${vulnerabilities.length + 1}`,
      title: `Cabeçalho ausente: ${h.name}`,
      severity: h.severityIfMissing,
      category: 'Cabeçalhos HTTP',
      description: h.purpose,
      recommendation: `Adicione "${h.name}" nas respostas do servidor ou proxy reverso.`,
    });
  }
  for (const p of openCritical.slice(0, 3)) {
    vulnerabilities.push({
      id: `vul-port-${p.port}`,
      title: `Porta sensível exposta: ${p.port} (${p.service})`,
      severity: p.riskLevel,
      category: 'Rede / Firewall',
      description: `A porta ${p.port} respondeu aberta para a internet pública.`,
      recommendation: `Bloqueie a porta ${p.port} no firewall externo e restrinja o acesso interno.`,
    });
  }
  if (telemetry.poweredByBanner || telemetry.serverBanner) {
    vulnerabilities.push({
      id: 'vul-banner',
      title: 'Versão / banner do servidor exposto',
      severity: 'baixa',
      category: 'Exposição de Dados',
      description: `Foram detectados cabeçalhos revelando tecnologia (${telemetry.serverBanner || telemetry.poweredByBanner}).`,
      recommendation: 'Desative X-Powered-By e oculte server_tokens no Nginx/Apache.',
    });
  }
  if (vulnerabilities.length === 0) {
    vulnerabilities.push({
      id: 'vul-ok',
      title: 'Monitoramento preventivo recomendado',
      severity: 'baixa',
      category: 'Boas Práticas',
      description: 'Não foram encontradas exposições críticas imediatas nesta rodada.',
      recommendation: 'Mantenha TLS renovado, dependências atualizadas e monitoramento periódico.',
    });
  }

  return {
    riskScoreLabel,
    summary,
    openPortExplanations,
    attackVectors,
    vulnerabilities,
    securityScripts: buildStackScriptsFromTelemetry(telemetry, stack),
  };
}

async function resolveDnsOverHttps(hostname: string): Promise<string[]> {
  const endpoints = [
    `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=A`,
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=A`,
  ];

  for (const endpoint of endpoints) {
    try {
      const res = await fetch(endpoint, {
        headers: endpoint.includes('cloudflare') ? { Accept: 'application/dns-json' } : undefined,
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) continue;
      const data = (await res.json()) as {
        Answer?: Array<{ type?: number; data?: string }>;
      };
      const ips = (data.Answer || [])
        .filter((a) => a.type === 1 && typeof a.data === 'string')
        .map((a) => String(a.data));
      if (ips.length > 0) return Array.from(new Set(ips));
    } catch {
      // try next DoH provider
    }
  }
  return [];
}

async function lookupGeoIpBrowser(ip: string): Promise<GeoLocationInfo> {
  try {
    const res = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, {
      signal: AbortSignal.timeout(5000),
    });
    if (res.ok) {
      const data = (await res.json()) as Record<string, unknown>;
      if (data.success !== false) {
        const conn = (data.connection as Record<string, unknown>) || {};
        return {
          ip,
          country: String(data.country || 'Desconhecido'),
          countryCode: String(data.country_code || 'XX'),
          region: String(data.region || ''),
          city: String(data.city || ''),
          lat: Number(data.latitude) || 0,
          lon: Number(data.longitude) || 0,
          isp: String(conn.isp || conn.org || 'Provedor não identificado'),
          org: String(conn.org || ''),
          asn: conn.asn ? `AS${conn.asn}` : '',
        };
      }
    }
  } catch {
    // fallback below
  }
  return {
    ip,
    country: 'Localização indisponível',
    countryCode: 'XX',
    region: '',
    city: '',
    lat: -23.5505,
    lon: -46.6333,
    isp: 'Provedor externo',
    org: '',
    asn: '',
  };
}

export async function runBrowserScan(params: {
  url: string;
  targetType: TargetType;
  stack: StackOption;
}): Promise<{ telemetry: NetworkTelemetry; analysis: SecurityAnalysis }> {
  const trimmed = params.url.trim();
  if (!trimmed || trimmed.length > 512) {
    throw new Error('Informe uma URL ou domínio válido. Exemplo: https://google.com');
  }

  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new Error('Formato de URL inválido. Exemplo: https://meusite.com.br');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Apenas protocolos HTTP e HTTPS são permitidos.');
  }

  const hostname = parsed.hostname.toLowerCase();
  if (isPrivateHostnameOrIp(hostname)) {
    throw new Error('Endereços locais ou privados não são permitidos para varredura externa.');
  }

  const ips = await resolveDnsOverHttps(hostname);
  if (ips.length === 0) {
    throw new Error(`Não foi possível resolver o domínio "${hostname}". Confira o endereço digitado.`);
  }

  const primaryIp = ips[0];
  if (isPrivateHostnameOrIp(primaryIp)) {
    throw new Error('O domínio resolve para um IP interno ou reservado.');
  }

  const geo = await lookupGeoIpBrowser(primaryIp);
  const isHttps = parsed.protocol === 'https:';

  const ports: PortScanResult[] = [
    {
      port: 443,
      service: 'HTTPS (Web Segura TLS/SSL)',
      protocol: 'HTTPS',
      status: isHttps ? 'open' : 'closed',
      riskLevel: 'baixa',
    },
    {
      port: 80,
      service: 'HTTP (Tráfego Web Não Criptografado)',
      protocol: 'HTTP',
      status: !isHttps ? 'open' : 'closed',
      riskLevel: 'media',
    },
  ];

  const headers: HeaderCheckResult[] = DEFAULT_HEADER_DEFS.map((def) => ({
    name: def.label,
    present: false,
    purpose: def.purpose,
    severityIfMissing: def.severityIfMissing,
  }));

  const telemetry: NetworkTelemetry = {
    normalizedUrl: parsed.toString(),
    hostname,
    reachable: true,
    protocolUsed: isHttps ? 'HTTPS' : 'HTTP',
    ipAddresses: ips,
    geo,
    tls: {
      enabled: isHttps,
      protocol: isHttps ? 'HTTPS ativo (verificação via navegador)' : undefined,
      authorized: isHttps,
    },
    ports,
    headers,
    scannedAt: new Date().toISOString(),
  };

  const analysis = buildSecurityAnalysisFromTelemetry(telemetry, params.targetType, params.stack, {
    browserOnly: true,
  });

  return { telemetry, analysis };
}

export function prepareWhatsAppLinkLocal(params: {
  phone: string;
  targetName: string;
  url?: string;
  severity: string;
  summary?: string;
  openPorts: number[];
}): { digits: string; message: string; waLink: string } {
  const digits = params.phone.replace(/\D/g, '');
  if (digits.length < 10 || digits.length > 15) {
    throw new Error('Número de WhatsApp inválido. Inclua DDI + DDD + Número (ex: 5511999999999).');
  }
  const portsText =
    params.openPorts.length > 0 ? params.openPorts.join(', ') : 'Nenhuma porta crítica aberta';
  const message = [
    `[SentinelaWeb Alerta - ${params.severity.toUpperCase()}]`,
    `Ativo: ${params.targetName.slice(0, 100)}`,
    params.url ? `Endereço: ${params.url.slice(0, 120)}` : '',
    `Portas abertas: ${portsText}`,
    params.summary ? `Resumo: ${params.summary.slice(0, 260)}` : '',
    'Acesse a plataforma para aplicar os scripts de proteção.',
  ]
    .filter(Boolean)
    .join('\n');
  return {
    digits,
    message,
    waLink: `https://wa.me/${digits}?text=${encodeURIComponent(message)}`,
  };
}
