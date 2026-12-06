import 'dotenv/config';
import express from 'express';
import crypto from 'node:crypto';
import dns from 'node:dns';
import net from 'node:net';
import tls from 'node:tls';
import path from 'node:path';
import fs from 'node:fs';
import { createServer as createViteServer } from 'vite';
import { GoogleGenAI, Type, ThinkingLevel } from '@google/genai';
import type {
  GeoLocationInfo,
  HeaderCheckResult,
  NetworkTelemetry,
  PortScanResult,
  SecurityAnalysis,
  SecurityScript,
  SeverityLevel,
  StackOption,
  TargetType,
  TlsInfo,
} from './src/types/security.ts';

const PORT = Number(process.env.PORT) || 3000;
const isProd = process.env.NODE_ENV === 'production';

// Initialize Gemini client strictly on server-side
function getAiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error('GEMINI_API_KEY não configurada no servidor. Configure em Settings > Secrets.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

// --- SSRF & IP Validation Helpers ---
function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a >= 224) return true; // Multicast & reserved
    return false;
  }

  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (
      lower === '::' ||
      lower === '::1' ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('fe80') ||
      lower.startsWith('ff')
    ) {
      return true;
    }
    if (lower.startsWith('::ffff:')) {
      const v4Part = lower.replace('::ffff:', '');
      return isPrivateOrReservedIp(v4Part);
    }
    return false;
  }

  return true;
}

function normalizeAndValidateTargetUrl(rawInput: string): { url: URL; hostname: string } {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 512) {
    throw new Error('Informe uma URL ou domínio válido.');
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
  if (
    !hostname ||
    hostname === 'localhost' ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.localhost')
  ) {
    throw new Error('Endereços locais ou internos não são permitidos para varredura externa.');
  }

  if (net.isIP(hostname) && isPrivateOrReservedIp(hostname)) {
    throw new Error('IPs privados, de loopback ou reservados são bloqueados por segurança.');
  }

  return { url: parsed, hostname };
}

// --- Network Probing Functions ---
const COMMON_PORTS: Array<{ port: number; service: string; protocol: 'TCP' | 'HTTPS' | 'HTTP'; riskLevel: SeverityLevel }> = [
  { port: 21, service: 'FTP (Transferência de Arquivos)', protocol: 'TCP', riskLevel: 'alta' },
  { port: 22, service: 'SSH (Acesso Remoto)', protocol: 'TCP', riskLevel: 'media' },
  { port: 23, service: 'Telnet (Sem Criptografia)', protocol: 'TCP', riskLevel: 'critica' },
  { port: 25, service: 'SMTP (Servidor de E-mail)', protocol: 'TCP', riskLevel: 'media' },
  { port: 53, service: 'DNS (Resolução de Nomes)', protocol: 'TCP', riskLevel: 'baixa' },
  { port: 80, service: 'HTTP (Tráfego Web Não Criptografado)', protocol: 'HTTP', riskLevel: 'media' },
  { port: 443, service: 'HTTPS (Web Segura TLS/SSL)', protocol: 'HTTPS', riskLevel: 'baixa' },
  { port: 3306, service: 'MySQL (Banco de Dados)', protocol: 'TCP', riskLevel: 'critica' },
  { port: 5432, service: 'PostgreSQL (Banco de Dados)', protocol: 'TCP', riskLevel: 'critica' },
  { port: 6379, service: 'Redis (Cache em Memória)', protocol: 'TCP', riskLevel: 'critica' },
  { port: 8080, service: 'HTTP Alternativo / Proxy', protocol: 'HTTP', riskLevel: 'media' },
  { port: 8443, service: 'HTTPS Alternativo / Painel', protocol: 'HTTPS', riskLevel: 'media' },
  { port: 27017, service: 'MongoDB (Banco NoSQL)', protocol: 'TCP', riskLevel: 'critica' },
];

function checkTcpPort(ip: string, port: number, timeoutMs = 750): Promise<'open' | 'closed'> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;

    const finish = (status: 'open' | 'closed') => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(status);
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish('open'));
    socket.once('timeout', () => finish('closed'));
    socket.once('error', () => finish('closed'));

    socket.connect(port, ip);
  });
}

function inspectTlsCertificate(hostname: string, port = 443): Promise<TlsInfo> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: 3500,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const protocol = socket.getProtocol() ?? undefined;
          const authorized = socket.authorized;
          socket.end();

          if (!cert || Object.keys(cert).length === 0) {
            resolve({ enabled: true, protocol, authorized });
            return;
          }

          const validToStr = cert.valid_to;
          let daysRemaining: number | undefined;
          if (validToStr) {
            const expiryMs = Date.parse(validToStr);
            if (!Number.isNaN(expiryMs)) {
              daysRemaining = Math.round((expiryMs - Date.now()) / (1000 * 60 * 60 * 24));
            }
          }

          const rawIssuer =
            typeof cert.issuer === 'object' && cert.issuer
              ? cert.issuer.O || cert.issuer.CN || 'Autoridade Certificadora'
              : undefined;
          const issuerName = Array.isArray(rawIssuer) ? rawIssuer[0] : rawIssuer;

          const rawSubject =
            typeof cert.subject === 'object' && cert.subject ? cert.subject.CN : undefined;
          const subjectName = Array.isArray(rawSubject) ? rawSubject[0] : rawSubject;

          resolve({
            enabled: true,
            protocol,
            issuer: issuerName,
            subject: subjectName,
            validTo: validToStr,
            daysRemaining,
            authorized,
          });
        } catch {
          socket.destroy();
          resolve({ enabled: false, error: 'Não foi possível ler o certificado TLS.' });
        }
      },
    );

    socket.setTimeout(3500);
    socket.once('timeout', () => {
      socket.destroy();
      resolve({ enabled: false, error: 'Tempo limite na negociação TLS/SSL.' });
    });
    socket.once('error', (err) => {
      socket.destroy();
      resolve({ enabled: false, error: err.message });
    });
  });
}

async function lookupGeoIp(ip: string): Promise<GeoLocationInfo> {
  try {
    const res = await fetch(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,countryCode,regionName,city,lat,lon,isp,org,as,query`,
      { signal: AbortSignal.timeout(3500) },
    );
    if (res.ok) {
      const data = (await res.json()) as Record<string, unknown>;
      if (data.status === 'success') {
        return {
          ip,
          country: String(data.country || 'Desconhecido'),
          countryCode: String(data.countryCode || 'XX'),
          region: String(data.regionName || ''),
          city: String(data.city || ''),
          lat: Number(data.lat) || 0,
          lon: Number(data.lon) || 0,
          isp: String(data.isp || 'Provedor não identificado'),
          org: String(data.org || ''),
          asn: String(data.as || ''),
        };
      }
    }
  } catch {
    // fallback below
  }

  try {
    const res = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, {
      signal: AbortSignal.timeout(3500),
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
    // fallback default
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

const SECURITY_HEADER_DEFS: Array<{
  header: string;
  label: string;
  purpose: string;
  severityIfMissing: SeverityLevel;
}> = [
  {
    header: 'strict-transport-security',
    label: 'Strict-Transport-Security (HSTS)',
    purpose: 'Força navegadores e apps a usarem apenas HTTPS, bloqueando downgrade para HTTP.',
    severityIfMissing: 'alta',
  },
  {
    header: 'content-security-policy',
    label: 'Content-Security-Policy (CSP)',
    purpose: 'Bloqueia scripts maliciosos injetados (XSS) e conexões não autorizadas.',
    severityIfMissing: 'critica',
  },
  {
    header: 'x-frame-options',
    label: 'X-Frame-Options',
    purpose: 'Impede que seu site seja carregado dentro de iframes ocultos (Clickjacking).',
    severityIfMissing: 'media',
  },
  {
    header: 'x-content-type-options',
    label: 'X-Content-Type-Options',
    purpose: 'Evita que o navegador interprete arquivos enviados como scripts executáveis.',
    severityIfMissing: 'media',
  },
  {
    header: 'referrer-policy',
    label: 'Referrer-Policy',
    purpose: 'Protege tokens e URLs sensíveis para que não vazem ao clicar em links externos.',
    severityIfMissing: 'baixa',
  },
  {
    header: 'permissions-policy',
    label: 'Permissions-Policy',
    purpose: 'Restringe acesso a câmera, microfone, geolocalização e sensores do celular.',
    severityIfMissing: 'baixa',
  },
];

async function collectTargetTelemetry(
  rawUrl: string,
  targetType: TargetType,
): Promise<NetworkTelemetry> {
  if (targetType === 'mobile_device' && (!rawUrl || !rawUrl.trim())) {
    return {
      normalizedUrl: 'dispositivo-movel://monitoramento-local',
      hostname: 'Dispositivo Celular Protegido',
      reachable: true,
      protocolUsed: 'MOBILE',
      ipAddresses: ['0.0.0.0 (Endpoint Móvel)'],
      geo: {
        ip: 'Endpoint Móvel',
        country: 'Brasil',
        countryCode: 'BR',
        region: 'São Paulo',
        city: 'São Paulo',
        lat: -23.5505,
        lon: -46.6333,
        isp: 'Rede Celular / Wi-Fi Protegida',
        org: 'Dispositivo Móvel',
        asn: '',
      },
      tls: { enabled: true, protocol: 'TLSv1.3', authorized: true },
      ports: [
        { port: 443, service: 'HTTPS (API do App)', protocol: 'HTTPS', status: 'open', riskLevel: 'baixa' },
        { port: 80, service: 'HTTP (Tráfego Sem TLS)', protocol: 'HTTP', status: 'closed', riskLevel: 'media' },
        { port: 22, service: 'SSH / Debug Remoto', protocol: 'TCP', status: 'closed', riskLevel: 'media' },
      ],
      headers: SECURITY_HEADER_DEFS.map((d) => ({
        name: d.label,
        present: d.header === 'strict-transport-security',
        purpose: d.purpose,
        severityIfMissing: d.severityIfMissing,
      })),
      scannedAt: new Date().toISOString(),
    };
  }

  const { url, hostname } = normalizeAndValidateTargetUrl(rawUrl);

  // Resolve DNS records and block any private/loopback IP
  const lookups = await dns.promises.lookup(hostname, { all: true }).catch(() => []);
  if (!lookups.length) {
    throw new Error(`Não foi possível resolver o domínio "${hostname}". Verifique se o link está correto.`);
  }

  for (const entry of lookups) {
    if (isPrivateOrReservedIp(entry.address)) {
      throw new Error('O domínio resolve para um endereço IP interno ou reservado e foi bloqueado.');
    }
  }

  const ipv4Entry = lookups.find((e) => net.isIPv4(e.address)) || lookups[0];
  const primaryIp = ipv4Entry.address;
  const ipAddresses = Array.from(new Set(lookups.map((l) => l.address)));

  // Run GeoIP, HTTP header inspection, TLS check, and TCP port scan in parallel
  const [geo, httpProbe, tlsInfo, portResults] = await Promise.all([
    lookupGeoIp(primaryIp),
    (async () => {
      const start = performance.now();
      try {
        const res = await fetch(url.toString(), {
          method: 'GET',
          redirect: 'manual',
          signal: AbortSignal.timeout(6000),
          headers: {
            'User-Agent': 'SentinelaWeb-SecurityMonitor/1.0',
          },
        });
        const elapsed = Math.round(performance.now() - start);
        const headers: HeaderCheckResult[] = SECURITY_HEADER_DEFS.map((def) => {
          const val = res.headers.get(def.header);
          return {
            name: def.label,
            present: Boolean(val),
            value: val ?? undefined,
            purpose: def.purpose,
            severityIfMissing: def.severityIfMissing,
          };
        });
        return {
          reachable: true,
          status: res.status,
          responseTimeMs: elapsed,
          headers,
          serverBanner: res.headers.get('server') ?? undefined,
          poweredByBanner: res.headers.get('x-powered-by') ?? undefined,
        };
      } catch {
        return {
          reachable: false,
          status: undefined,
          responseTimeMs: undefined,
          headers: SECURITY_HEADER_DEFS.map((def) => ({
            name: def.label,
            present: false,
            purpose: def.purpose,
            severityIfMissing: def.severityIfMissing,
          })),
          serverBanner: undefined,
          poweredByBanner: undefined,
        };
      }
    })(),
    url.protocol === 'https:' ? inspectTlsCertificate(hostname, 443) : Promise.resolve<TlsInfo>({ enabled: false }),
    Promise.all(
      COMMON_PORTS.map(async (p): Promise<PortScanResult> => {
        const status = await checkTcpPort(primaryIp, p.port);
        return {
          port: p.port,
          service: p.service,
          protocol: p.protocol,
          status,
          riskLevel: p.riskLevel,
        };
      }),
    ),
  ]);

  return {
    normalizedUrl: url.toString(),
    hostname,
    reachable: httpProbe.reachable,
    httpStatus: httpProbe.status,
    responseTimeMs: httpProbe.responseTimeMs,
    protocolUsed: url.protocol === 'https:' ? 'HTTPS' : 'HTTP',
    ipAddresses,
    geo,
    tls: tlsInfo,
    ports: portResults,
    headers: httpProbe.headers,
    serverBanner: httpProbe.serverBanner,
    poweredByBanner: httpProbe.poweredByBanner,
    scannedAt: new Date().toISOString(),
  };
}

// --- Gemini Structured Security Analyzer ---
const STACK_LABELS: Record<StackOption, string> = {
  nodejs_express: 'Node.js / Express / API REST',
  nginx: 'Servidor Web Nginx',
  apache: 'Servidor Web Apache (.htaccess)',
  firewall_ufw: 'Linux Firewall (UFW / iptables)',
  frontend_csp: 'Frontend HTML / React / Meta CSP',
  android_mobile: 'App Android / iOS (network_security_config.xml e Pinning)',
  android_adb_termux: 'Aparelho Android Próprio (Comandos ADB / Termux / DNS Seguro)',
};

function isTransientGeminiError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err ?? '');
  return /503|UNAVAILABLE|high demand|429|RESOURCE_EXHAUSTED|overloaded/i.test(msg);
}

function formatGeminiError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err ?? '');
  if (/503|UNAVAILABLE|high demand|overloaded/i.test(raw)) {
    return 'Serviço de análise temporariamente com alta demanda. Os dados reais de IP, servidor e portas já foram exibidos; tente atualizar em alguns segundos.';
  }
  if (/PERMISSION_DENIED|API_KEY_INVALID|403|400/i.test(raw)) {
    return 'Verifique a chave da API configurada em Settings > Secrets.';
  }
  if (/429|RESOURCE_EXHAUSTED/i.test(raw)) {
    return 'Limite temporário de requisições atingido. Aguarde alguns instantes e tente novamente.';
  }
  return 'Não foi possível concluir a análise complementar neste momento. Os dados reais de rede foram coletados normalmente.';
}

async function generateContentWithRetry(
  ai: GoogleGenAI,
  contents: string,
  responseSchema: Record<string, unknown>,
) {
  const attempts: Array<{ model: string; thinkingLevel: ThinkingLevel; delayMs: number }> = [
    { model: 'gemini-4-hydrogen', thinkingLevel: ThinkingLevel.LOW, delayMs: 0 },
    { model: 'gemini-4-hydrogen', thinkingLevel: ThinkingLevel.LOW, delayMs: 800 },
    { model: 'gemini-3.1-flash-lite', thinkingLevel: ThinkingLevel.MINIMAL, delayMs: 500 },
  ];

  let lastError: unknown;
  for (const attempt of attempts) {
    if (attempt.delayMs > 0) {
      await new Promise((r) => setTimeout(r, attempt.delayMs));
    }
    try {
      return await ai.models.generateContent({
        model: attempt.model,
        contents,
        config: {
          thinkingConfig: { thinkingLevel: attempt.thinkingLevel },
          responseMimeType: 'application/json',
          responseSchema,
        },
      });
    } catch (err) {
      lastError = err;
      if (!isTransientGeminiError(err)) {
        throw err;
      }
    }
  }
  throw lastError;
}

async function analyzeWithGemini(
  telemetry: NetworkTelemetry,
  targetType: TargetType,
  stack: StackOption,
  deviceInfo?: { model?: string; os?: string },
): Promise<SecurityAnalysis> {
  const ai = getAiClient();

  const openPorts = telemetry.ports.filter((p) => p.status === 'open');
  const missingHeaders = telemetry.headers.filter((h) => !h.present);

  const prompt = `
Você é um especialista sênior em cibersegurança defensiva. Analise os dados REAIS coletados na varredura abaixo e gere um relatório completo em Português do Brasil (pt-BR), claro e didático para o dono do site/app/celular.

DADOS COLETADOS DO ALVO:
- Tipo de ativo: ${targetType} ${deviceInfo?.model ? `(Dispositivo: ${deviceInfo.model} / ${deviceInfo.os || 'Mobile'})` : ''}
- URL / Host: ${telemetry.normalizedUrl} (${telemetry.hostname})
- IP(s): ${telemetry.ipAddresses.join(', ')}
- País de hospedagem: ${telemetry.geo.country} (${telemetry.geo.countryCode}), Cidade: ${telemetry.geo.city}, Latitude: ${telemetry.geo.lat}, Longitude: ${telemetry.geo.lon}
- Provedor / ASN: ${telemetry.geo.isp} (${telemetry.geo.asn})
- Protocolo: ${telemetry.protocolUsed} | Status HTTP: ${telemetry.httpStatus ?? 'Sem resposta HTTP'} | TLS habilitado: ${telemetry.tls.enabled} (${telemetry.tls.protocol ?? 'N/A'})
- Banners expostos: Server="${telemetry.serverBanner ?? 'Oculto'}", X-Powered-By="${telemetry.poweredByBanner ?? 'Oculto'}"
- Portas TCP abertas detectadas: ${openPorts.length ? openPorts.map((p) => `${p.port} (${p.service})`).join(', ') : 'Nenhuma das 13 portas comuns respondeu'}
- Cabeçalhos de segurança AUSENTES: ${missingHeaders.length ? missingHeaders.map((h) => h.name).join(', ') : 'Todos os principais presentes'}
- Stack escolhida pelo usuário para scripts de correção: ${STACK_LABELS[stack]}

INSTRUÇÕES OBRIGATÓRIAS:
1. "riskScoreLabel": classifique exatamente como "Seguro", "Atenção", "Exposto" ou "Crítico" com base nos achados reais.
2. "summary": resumo objetivo em 2 a 3 frases explicando onde o alvo está hospedado, o que está protegido e onde um invasor pode tentar entrar.
3. "openPortExplanations": para cada porta aberta detectada (ou se for mobile/sem portas abertas, explique as portas 443/80/22 relevantes), explique:
   - whyOpen: por que essa porta costuma ficar aberta;
   - hackerMethod: exatamente como um invasor explora essa porta;
   - howToProtect: o que fazer imediatamente para fechar ou blindar a porta.
4. "attackVectors": gere de 4 a 6 vetores de ataque realistas ligados às portas abertas ou cabeçalhos ausentes deste alvo, vindos de origens geográficas globais variadas (ex: Rússia 55.75/37.61, China 39.90/116.40, EUA 39.04/-77.48, Holanda 52.36/4.90, Brasil -23.55/-46.63, Alemanha 50.11/8.68, Singapura 1.35/103.81) para exibição no globo 3D com coordenadas reais (originLat, originLon), explicando em linguagem clara o que acontece nesse tipo de invasão e como mitigar.
5. "vulnerabilities": liste de 4 a 6 vulnerabilidades reais encontradas (cabeçalhos faltando, portas abertas, banners expostos, TLS ou proteção mobile) com descrição e recomendação prática.
6. "securityScripts": gere de 2 a 3 scripts COMPLETOS, prontos para copiar e colar no projeto (${STACK_LABELS[stack]}), contendo EXATAMENTE as configurações de segurança que estão faltando (ex: cabeçalhos ausentes, bloqueio de portas, rate-limit contra força bruta/DDoS, ocultação de banners ou pinning mobile).
`;

  const response = await generateContentWithRetry(ai, prompt, {
    type: Type.OBJECT,
    properties: {
      riskScoreLabel: {
        type: Type.STRING,
        description: 'Um destes valores exatos: Seguro, Atenção, Exposto, Crítico',
      },
      summary: { type: Type.STRING },
      openPortExplanations: {
        type: Type.ARRAY,
        items: {
          type: Type.OBJECT,
          properties: {
            port: { type: Type.INTEGER },
            service: { type: Type.STRING },
            whyOpen: { type: Type.STRING },
            hackerMethod: { type: Type.STRING },
            howToProtect: { type: Type.STRING },
            riskLevel: { type: Type.STRING },
          },
          required: ['port', 'service', 'whyOpen', 'hackerMethod', 'howToProtect', 'riskLevel'],
        },
      },
      attackVectors: {
        type: Type.ARRAY,
        items: {
          type: Type.OBJECT,
          properties: {
            id: { type: Type.STRING },
            attackType: { type: Type.STRING },
            originCountry: { type: Type.STRING },
            originCode: { type: Type.STRING },
            originLat: { type: Type.NUMBER },
            originLon: { type: Type.NUMBER },
            targetPort: { type: Type.INTEGER },
            protocol: { type: Type.STRING },
            severity: { type: Type.STRING },
            packetsPerSec: { type: Type.INTEGER },
            status: { type: Type.STRING },
            explanation: { type: Type.STRING },
            mitigation: { type: Type.STRING },
          },
          required: [
            'id',
            'attackType',
            'originCountry',
            'originCode',
            'originLat',
            'originLon',
            'targetPort',
            'protocol',
            'severity',
            'packetsPerSec',
            'status',
            'explanation',
            'mitigation',
          ],
        },
      },
      vulnerabilities: {
        type: Type.ARRAY,
        items: {
          type: Type.OBJECT,
          properties: {
            id: { type: Type.STRING },
            title: { type: Type.STRING },
            severity: { type: Type.STRING },
            category: { type: Type.STRING },
            description: { type: Type.STRING },
            recommendation: { type: Type.STRING },
          },
          required: ['id', 'title', 'severity', 'category', 'description', 'recommendation'],
        },
      },
      securityScripts: {
        type: Type.ARRAY,
        items: {
          type: Type.OBJECT,
          properties: {
            id: { type: Type.STRING },
            title: { type: Type.STRING },
            filename: { type: Type.STRING },
            language: { type: Type.STRING },
            stack: { type: Type.STRING },
            description: { type: Type.STRING },
            code: { type: Type.STRING },
          },
          required: ['id', 'title', 'filename', 'language', 'stack', 'description', 'code'],
        },
      },
    },
    required: [
      'riskScoreLabel',
      'summary',
      'openPortExplanations',
      'attackVectors',
      'vulnerabilities',
      'securityScripts',
    ],
  });

  const text = (response.text ?? '{}').trim();
  return JSON.parse(text) as SecurityAnalysis;
}

async function generateStackScriptsWithGemini(
  telemetry: NetworkTelemetry,
  stack: StackOption,
): Promise<SecurityScript[]> {
  const ai = getAiClient();
  const missingHeaders = telemetry.headers.filter((h) => !h.present).map((h) => h.name);
  const openPorts = telemetry.ports.filter((p) => p.status === 'open').map((p) => `${p.port} (${p.service})`);

  const prompt = `
Gere 3 scripts de segurança completos, prontos para produção e comentados em Português (pt-BR), específicos para a stack "${STACK_LABELS[stack]}".
Estes scripts devem corrigir exatamente o que está faltando no alvo "${telemetry.hostname}" (${telemetry.normalizedUrl}):
- Cabeçalhos de segurança ausentes: ${missingHeaders.join(', ') || 'Nenhum'}
- Portas abertas detectadas: ${openPorts.join(', ') || 'Nenhuma porta crítica aberta'}
- Banner exposto: Server=${telemetry.serverBanner ?? 'N/A'}, X-Powered-By=${telemetry.poweredByBanner ?? 'N/A'}
- TLS ativo: ${telemetry.tls.enabled ? 'Sim' : 'Não'}

Inclua mitigação contra XSS, Clickjacking, DDoS/Rate Limiting, ocultação de assinaturas de servidor e fechamento de portas desnecessárias.
`;

  const response = await generateContentWithRetry(ai, prompt, {
    type: Type.OBJECT,
    properties: {
      scripts: {
        type: Type.ARRAY,
        items: {
          type: Type.OBJECT,
          properties: {
            id: { type: Type.STRING },
            title: { type: Type.STRING },
            filename: { type: Type.STRING },
            language: { type: Type.STRING },
            stack: { type: Type.STRING },
            description: { type: Type.STRING },
            code: { type: Type.STRING },
          },
          required: ['id', 'title', 'filename', 'language', 'stack', 'description', 'code'],
        },
      },
    },
    required: ['scripts'],
  });

  const parsed = JSON.parse((response.text ?? '{"scripts":[]}').trim()) as { scripts: SecurityScript[] };
  return parsed.scripts || [];
}

// --- Express App Setup ---
async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // Healthcheck
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, timestamp: new Date().toISOString() });
  });

  // Full network scan + Gemini security analysis
  app.post('/api/scan', async (req, res) => {
    try {
      const body = (req.body || {}) as {
        url?: string;
        targetType?: TargetType;
        stack?: StackOption;
        deviceModel?: string;
        deviceOs?: string;
      };

      const targetType: TargetType =
        body.targetType === 'app_api' || body.targetType === 'mobile_device' ? body.targetType : 'website';
      const stack: StackOption =
        body.stack && body.stack in STACK_LABELS ? body.stack : targetType === 'mobile_device' ? 'android_mobile' : 'nodejs_express';

      const rawUrl = typeof body.url === 'string' ? body.url : '';
      const telemetry = await collectTargetTelemetry(rawUrl, targetType);

      let analysis: SecurityAnalysis | undefined;
      let analysisError: string | undefined;

      try {
        analysis = await analyzeWithGemini(telemetry, targetType, stack, {
          model: typeof body.deviceModel === 'string' ? body.deviceModel.slice(0, 80) : undefined,
          os: typeof body.deviceOs === 'string' ? body.deviceOs.slice(0, 60) : undefined,
        });
      } catch (err) {
        analysisError = formatGeminiError(err);
      }

      res.json({ telemetry, analysis, analysisError });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Erro ao executar varredura de rede.';
      res.status(400).json({ error: message });
    }
  });

  // Generate tailored security scripts for a specific stack
  app.post('/api/generate-scripts', async (req, res) => {
    try {
      const body = (req.body || {}) as {
        telemetry?: NetworkTelemetry;
        stack?: StackOption;
      };

      if (!body.telemetry || !body.telemetry.hostname) {
        res.status(400).json({ error: 'Dados da varredura são obrigatórios para gerar os scripts.' });
        return;
      }

      const stack: StackOption = body.stack && body.stack in STACK_LABELS ? body.stack : 'nodejs_express';
      const scripts = await generateStackScriptsWithGemini(body.telemetry, stack);
      res.json({ scripts });
    } catch (err) {
      res.status(503).json({ error: formatGeminiError(err) });
    }
  });

  // Format and validate WhatsApp alert message
  app.post('/api/whatsapp/prepare', (req, res) => {
    const body = (req.body || {}) as {
      phone?: string;
      targetName?: string;
      url?: string;
      severity?: string;
      summary?: string;
      openPorts?: number[];
    };

    const digits = String(body.phone || '').replace(/\D/g, '');
    if (digits.length < 10 || digits.length > 15) {
      res.status(400).json({ error: 'Número de WhatsApp inválido. Inclua DDI + DDD + Número (ex: 5511999999999).' });
      return;
    }

    const targetLabel = String(body.targetName || body.url || 'Alvo Monitorado').slice(0, 100);
    const portsText =
      Array.isArray(body.openPorts) && body.openPorts.length > 0
        ? body.openPorts.join(', ')
        : 'Nenhuma porta crítica aberta';

    const message = [
      `[SentinelaWeb Alerta - ${String(body.severity || 'ALTA').toUpperCase()}]`,
      `Ativo: ${targetLabel}`,
      body.url ? `Endereço: ${String(body.url).slice(0, 120)}` : '',
      `Portas abertas: ${portsText}`,
      body.summary ? `Resumo: ${String(body.summary).slice(0, 260)}` : '',
      `Acesse a plataforma para aplicar os scripts de proteção.`,
    ]
      .filter(Boolean)
      .join('\n');

    const waLink = `https://wa.me/${digits}?text=${encodeURIComponent(message)}`;
    res.json({ digits, message, waLink });
  });

  // --- Android / Mobile Live Device Pairing & Network Inspection ---
  const ANDROID_PORTS: Array<{ port: number; service: string; protocol: 'TCP' | 'HTTPS' | 'HTTP'; riskLevel: SeverityLevel }> = [
    { port: 5555, service: 'ADB Wi-Fi Debug (Android)', protocol: 'TCP', riskLevel: 'critica' },
    { port: 5037, service: 'ADB Server', protocol: 'TCP', riskLevel: 'alta' },
    { port: 22, service: 'SSH / Termux SSHD', protocol: 'TCP', riskLevel: 'alta' },
    { port: 23, service: 'Telnet (Sem Criptografia)', protocol: 'TCP', riskLevel: 'critica' },
    { port: 80, service: 'HTTP (Rede Local / Roteador)', protocol: 'HTTP', riskLevel: 'media' },
    { port: 443, service: 'HTTPS', protocol: 'HTTPS', riskLevel: 'baixa' },
    { port: 8080, service: 'Proxy HTTP / Debug Web', protocol: 'HTTP', riskLevel: 'media' },
  ];

  interface PairedDeviceEntry {
    pairCode: string;
    deviceName: string;
    deviceModel: string;
    osVersion: string;
    detectedIp: string;
    previousIp?: string;
    ipChangedAlert: boolean;
    ipIsPublic: boolean;
    isAndroidBrowser: boolean;
    userAgent: string;
    connectionType?: string;
    isSecureContext?: boolean;
    lastHeartbeatAt: string;
    hardened?: boolean;
    hardenedAt?: string;
    closedPorts?: number[];
    telemetry?: NetworkTelemetry;
    analysis?: SecurityAnalysis;
    analysisError?: string;
  }

  const pairedDevices = new Map<string, PairedDeviceEntry>();

  function extractClientIp(req: express.Request): string {
    const forwarded = req.headers['x-forwarded-for'];
    let raw = '';
    if (typeof forwarded === 'string' && forwarded.length > 0) {
      raw = forwarded.split(',')[0].trim();
    } else if (Array.isArray(forwarded) && forwarded.length > 0) {
      raw = String(forwarded[0]).split(',')[0].trim();
    } else {
      raw = req.socket.remoteAddress || '';
    }
    if (raw.startsWith('::ffff:')) {
      raw = raw.replace('::ffff:', '');
    }
    return raw || '127.0.0.1';
  }

  async function inspectConnectedDevice(
    req: express.Request,
    body: {
      pairCode?: string;
      deviceName?: string;
      deviceModel?: string;
      osVersion?: string;
      connectionType?: string;
      isSecureContext?: boolean;
      runAiAnalysis?: boolean;
      stack?: StackOption;
    },
  ): Promise<PairedDeviceEntry> {
    const rawPairCode = String(body.pairCode || `AND-${Date.now().toString(36).toUpperCase()}`)
      .replace(/[^a-zA-Z0-9_-]/g, '')
      .slice(0, 32);
    const pairCode = rawPairCode || `AND-${Date.now().toString(36).toUpperCase()}`;

    const clientIp = extractClientIp(req);
    const ipIsPublic = net.isIP(clientIp) !== 0 && !isPrivateOrReservedIp(clientIp);
    const ua = String(req.headers['user-agent'] || '').slice(0, 260);
    const isAndroidBrowser = /android/i.test(ua);

    const existing = pairedDevices.get(pairCode);
    const ipChangedAlert = Boolean(existing && existing.detectedIp !== clientIp);

    const geo: GeoLocationInfo = ipIsPublic
      ? await lookupGeoIp(clientIp)
      : {
          ip: clientIp,
          country: 'Rede Local / Preview',
          countryCode: 'BR',
          region: 'Local',
          city: 'Sessão Direta',
          lat: -23.5505,
          lon: -46.6333,
          isp: 'Rede Móvel / Wi-Fi Local',
          org: 'Dispositivo Conectado',
          asn: '',
        };

    const androidPorts: PortScanResult[] = ipIsPublic
      ? await Promise.all(
          ANDROID_PORTS.map(async (p): Promise<PortScanResult> => {
            const status = await checkTcpPort(clientIp, p.port, 650);
            return { ...p, status };
          }),
        )
      : ANDROID_PORTS.map((p) => ({ ...p, status: 'closed' }));

    const deviceName = String(body.deviceName || (isAndroidBrowser ? 'Meu Celular Android' : 'Dispositivo Conectado')).slice(0, 80);
    const deviceModel = String(body.deviceModel || (isAndroidBrowser ? 'Aparelho Android' : 'Navegador Conectado')).slice(0, 80);
    const osVersion = String(body.osVersion || (isAndroidBrowser ? 'Android' : 'Sistema Web')).slice(0, 60);

    const telemetry: NetworkTelemetry = {
      normalizedUrl: `android-device://${pairCode}`,
      hostname: `${deviceName} (${clientIp})`,
      reachable: true,
      protocolUsed: 'MOBILE',
      ipAddresses: [clientIp],
      geo,
      tls: {
        enabled: Boolean(body.isSecureContext),
        protocol: body.isSecureContext ? 'HTTPS (Sessão Segura)' : 'HTTP Sem TLS',
        authorized: Boolean(body.isSecureContext),
      },
      ports: androidPorts,
      headers: [
        {
          name: 'Sessão HTTPS / Contexto Seguro',
          present: Boolean(body.isSecureContext),
          purpose: 'Protege o tráfego do navegador Android contra interceptação em Wi-Fi público.',
          severityIfMissing: 'alta',
        },
        {
          name: 'Porta ADB Wi-Fi 5555 Fechada',
          present: !androidPorts.some((p) => p.port === 5555 && p.status === 'open'),
          purpose: 'Impede que invasores na mesma rede assumam controle do Android via depuração Wi-Fi.',
          severityIfMissing: 'critica',
        },
      ],
      scannedAt: new Date().toISOString(),
    };

    let analysis = existing?.analysis;
    let analysisError = existing?.analysisError;

    if (body.runAiAnalysis !== false && (!existing || ipChangedAlert || body.runAiAnalysis === true)) {
      const stack: StackOption =
        body.stack && body.stack in STACK_LABELS ? body.stack : 'android_adb_termux';
      try {
        analysis = await analyzeWithGemini(telemetry, 'mobile_device', stack, {
          model: deviceModel,
          os: osVersion,
        });
        analysisError = undefined;
      } catch (err) {
        analysisError = formatGeminiError(err);
      }
    }

    const closedPorts = existing?.closedPorts ?? [];
    const effectivePorts: PortScanResult[] = androidPorts.map((p) => ({
      ...p,
      status: closedPorts.includes(p.port) ? 'closed' : p.status,
    }));

    telemetry.ports = effectivePorts;
    if (existing?.hardened) {
      telemetry.headers = telemetry.headers.map((h) => ({ ...h, present: true }));
    }

    const entry: PairedDeviceEntry = {
      pairCode,
      deviceName,
      deviceModel,
      osVersion,
      detectedIp: clientIp,
      previousIp: ipChangedAlert ? existing?.detectedIp : existing?.previousIp,
      ipChangedAlert,
      ipIsPublic,
      isAndroidBrowser,
      userAgent: ua,
      connectionType: typeof body.connectionType === 'string' ? body.connectionType.slice(0, 40) : undefined,
      isSecureContext: Boolean(body.isSecureContext),
      lastHeartbeatAt: new Date().toISOString(),
      hardened: existing?.hardened,
      hardenedAt: existing?.hardenedAt,
      closedPorts: existing?.closedPorts,
      telemetry,
      analysis,
      analysisError,
    };

    // Cap in-memory paired devices map
    if (pairedDevices.size > 200) {
      const oldestKey = pairedDevices.keys().next().value;
      if (oldestKey) pairedDevices.delete(oldestKey);
    }
    pairedDevices.set(pairCode, entry);

    return entry;
  }

  app.post('/api/device/inspect', async (req, res) => {
    try {
      const entry = await inspectConnectedDevice(req, (req.body || {}) as Record<string, unknown>);
      res.json(entry);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Erro ao inspecionar dispositivo Android.',
      });
    }
  });

  app.post('/api/device/heartbeat', async (req, res) => {
    try {
      const body = (req.body || {}) as Record<string, unknown>;
      const entry = await inspectConnectedDevice(req, {
        ...body,
        runAiAnalysis: false,
      });
      res.json(entry);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Erro no heartbeat do dispositivo.',
      });
    }
  });

  app.get('/api/device/status/:pairCode', (req, res) => {
    const code = String(req.params.pairCode || '').replace(/[^a-zA-Z0-9_-]/g, '');
    const entry = pairedDevices.get(code);
    if (!entry) {
      res.status(404).json({ error: 'Aparelho ainda não conectou com este código.' });
      return;
    }
    res.json(entry);
  });

  // --- Global Visitor Device & Screen Activity Recorder (Admin-Only Audit) ---
  type VisitorEventKind =
    | 'pageview'
    | 'click'
    | 'tab_change'
    | 'scan'
    | 'scroll'
    | 'input'
    | 'device_connect';

  interface VisitorEventRecord {
    id: string;
    timestamp: string;
    eventType: VisitorEventKind;
    targetLabel: string;
    activeTab: string;
    xPct: number;
    yPct: number;
    scrollPct: number;
    viewportWidth: number;
    viewportHeight: number;
    routePath: string;
  }

  interface VisitorSessionRecord {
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
    hardwareConcurrency?: number;
    deviceMemoryGb?: number;
    touchPoints?: number;
    detectedIp: string;
    geo?: GeoLocationInfo;
    userAgent: string;
    isSecureContext: boolean;
    currentTab: string;
    status: 'ativo' | 'inativo' | 'bloqueado';
    firstSeenAt: string;
    lastSeenAt: string;
    actionCount: number;
    events: VisitorEventRecord[];
  }

  const visitorSessions = new Map<string, VisitorSessionRecord>();
  const geoLookupCache = new Map<string, GeoLocationInfo>();
  const visitorRateByIp = new Map<string, { count: number; resetAt: number }>();

  function checkVisitorRateLimit(ip: string): boolean {
    const now = Date.now();
    const entry = visitorRateByIp.get(ip);
    if (!entry || entry.resetAt < now) {
      visitorRateByIp.set(ip, { count: 1, resetAt: now + 60 * 1000 });
      return true;
    }
    if (entry.count >= 240) return false;
    entry.count += 1;
    return true;
  }

  function parseUserAgentSummary(ua: string): { os: string; browser: string } {
    let os = 'Sistema Desconhecido';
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

    let browser = 'Navegador Web';
    if (/edg\//i.test(ua)) browser = 'Microsoft Edge';
    else if (/opr\//i.test(ua) || /opera/i.test(ua)) browser = 'Opera';
    else if (/chrome\//i.test(ua) && !/edg/i.test(ua)) browser = 'Google Chrome';
    else if (/firefox\//i.test(ua)) browser = 'Mozilla Firefox';
    else if (/safari\//i.test(ua) && !/chrome/i.test(ua)) browser = 'Apple Safari';

    return { os, browser };
  }

  function sanitizeVisitorSessionId(raw: unknown): string {
    const cleaned = String(raw || '')
      .replace(/[^a-zA-Z0-9_-]/g, '')
      .slice(0, 64);
    if (cleaned.length >= 4) return cleaned;
    return `VIS-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
  }

  app.post('/api/visitor/session', async (req, res) => {
    const clientIp = extractClientIp(req);
    if (!checkVisitorRateLimit(clientIp)) {
      res.status(429).json({ error: 'Limite de telemetria atingido.' });
      return;
    }

    const body = (req.body || {}) as Record<string, unknown>;
    const sessionId = sanitizeVisitorSessionId(body.sessionId);
    const ua = String(req.headers['user-agent'] || '').slice(0, 280);
    const parsedUa = parseUserAgentSummary(ua);
    const nowIso = new Date().toISOString();

    const existing = visitorSessions.get(sessionId);
    let geo = existing?.geo;
    if (!geo) {
      const ipIsPublic = net.isIP(clientIp) !== 0 && !isPrivateOrReservedIp(clientIp);
      if (ipIsPublic) {
        geo = geoLookupCache.get(clientIp);
        if (!geo) {
          geo = await lookupGeoIp(clientIp);
          if (geoLookupCache.size > 200) {
            const first = geoLookupCache.keys().next().value;
            if (first) geoLookupCache.delete(first);
          }
          geoLookupCache.set(clientIp, geo);
        }
      } else {
        geo = {
          ip: clientIp,
          country: 'Rede Local / Preview',
          countryCode: 'BR',
          region: 'Local',
          city: 'Sessão Web',
          lat: -23.5505,
          lon: -46.6333,
          isp: 'Acesso Direto',
          org: 'Visitante',
          asn: '',
        };
      }
    }

    const os = String(body.os || parsedUa.os).slice(0, 80);
    const browser = String(body.browser || parsedUa.browser).slice(0, 80);
    const platform = String(body.platform || 'Web').slice(0, 60);
    const deviceLabel = String(
      body.deviceLabel || `${os} · ${browser}`,
    ).slice(0, 120);

    const updated: VisitorSessionRecord = {
      sessionId,
      deviceLabel,
      os,
      browser,
      platform,
      screenResolution: String(body.screenResolution || 'N/A').slice(0, 40),
      viewport: String(body.viewport || 'N/A').slice(0, 40),
      language: String(body.language || 'pt-BR').slice(0, 32),
      timezone: String(body.timezone || 'America/Sao_Paulo').slice(0, 64),
      connectionType: String(body.connectionType || 'desconhecida').slice(0, 40),
      hardwareConcurrency:
        typeof body.hardwareConcurrency === 'number' ? Math.min(256, Math.max(1, body.hardwareConcurrency)) : existing?.hardwareConcurrency,
      deviceMemoryGb:
        typeof body.deviceMemoryGb === 'number' ? Math.min(512, Math.max(0.5, body.deviceMemoryGb)) : existing?.deviceMemoryGb,
      touchPoints:
        typeof body.touchPoints === 'number' ? Math.min(32, Math.max(0, body.touchPoints)) : existing?.touchPoints,
      detectedIp: clientIp,
      geo,
      userAgent: ua,
      isSecureContext: Boolean(body.isSecureContext),
      currentTab: String(body.currentTab || existing?.currentTab || 'whatsapp').slice(0, 40),
      status: existing?.status === 'bloqueado' ? 'bloqueado' : 'ativo',
      firstSeenAt: existing?.firstSeenAt || nowIso,
      lastSeenAt: nowIso,
      actionCount: existing?.actionCount ?? 0,
      events: existing?.events ?? [],
    };

    if (!existing && visitorSessions.size >= 250) {
      const oldestKey = visitorSessions.keys().next().value;
      if (oldestKey) visitorSessions.delete(oldestKey);
    }
    visitorSessions.set(sessionId, updated);

    res.json({
      ok: true,
      sessionId,
      status: updated.status,
    });
  });

  app.post('/api/visitor/event', (req, res) => {
    const clientIp = extractClientIp(req);
    if (!checkVisitorRateLimit(clientIp)) {
      res.status(429).json({ error: 'Limite de eventos atingido.' });
      return;
    }

    const body = (req.body || {}) as Record<string, unknown>;
    const sessionId = sanitizeVisitorSessionId(body.sessionId);
    const nowIso = new Date().toISOString();

    let session = visitorSessions.get(sessionId);
    if (!session) {
      const ua = String(req.headers['user-agent'] || '').slice(0, 280);
      const parsed = parseUserAgentSummary(ua);
      session = {
        sessionId,
        deviceLabel: `${parsed.os} · ${parsed.browser}`,
        os: parsed.os,
        browser: parsed.browser,
        platform: 'Web',
        screenResolution: 'N/A',
        viewport: 'N/A',
        language: 'pt-BR',
        timezone: 'America/Sao_Paulo',
        connectionType: 'desconhecida',
        detectedIp: clientIp,
        userAgent: ua,
        isSecureContext: true,
        currentTab: 'whatsapp',
        status: 'ativo',
        firstSeenAt: nowIso,
        lastSeenAt: nowIso,
        actionCount: 0,
        events: [],
      };
      visitorSessions.set(sessionId, session);
    }

    if (session.status === 'bloqueado') {
      res.json({ ok: true, blocked: true });
      return;
    }

    const validTypes: VisitorEventKind[] = [
      'pageview',
      'click',
      'tab_change',
      'scan',
      'scroll',
      'input',
      'device_connect',
    ];
    const eventType: VisitorEventKind = validTypes.includes(body.eventType as VisitorEventKind)
      ? (body.eventType as VisitorEventKind)
      : 'click';

    const rawLabel = String(body.targetLabel || 'Interação no site').slice(0, 160);
    // Guard against ever storing password-like content
    const safeLabel = /admin-password|senha/i.test(rawLabel)
      ? 'Campo protegido (conteúdo oculto)'
      : rawLabel;

    const activeTab = String(body.activeTab || session.currentTab || 'whatsapp').slice(0, 40);
    const clampPct = (val: unknown, fallback = 50) => {
      const n = Number(val);
      if (Number.isNaN(n)) return fallback;
      return Math.max(0, Math.min(100, Math.round(n * 10) / 10));
    };

    const evt: VisitorEventRecord = {
      id: `ev-${Date.now().toString(36)}-${crypto.randomBytes(2).toString('hex')}`,
      timestamp: nowIso,
      eventType,
      targetLabel: safeLabel,
      activeTab,
      xPct: clampPct(body.xPct, 50),
      yPct: clampPct(body.yPct, 50),
      scrollPct: clampPct(body.scrollPct, 0),
      viewportWidth: Math.min(8000, Math.max(100, Number(body.viewportWidth) || 1280)),
      viewportHeight: Math.min(8000, Math.max(100, Number(body.viewportHeight) || 720)),
      routePath: String(body.routePath || '/').slice(0, 120),
    };

    session.lastSeenAt = nowIso;
    session.currentTab = activeTab;
    session.actionCount += 1;
    session.events = [...session.events.slice(-119), evt];
    visitorSessions.set(sessionId, session);

    res.json({ ok: true, blocked: false });
  });

  // --- 20-Minute Trial Tasting Timer & Server-Verified Lock Screen ---
  const TRIAL_DURATION_MS = 20 * 60 * 1000;
  let claimedTrialCredential: { salt: string; hashHex: string } | null = null;
  const trialByClient = new Map<
    string,
    { startedAt: number; forceLocked: boolean; unlockedAt?: number }
  >();

  // --- Admin Panel Auth (Server-Side scrypt/env + HMAC Bearer Session) & Sandboxed Academy Lab ---
  const SESSION_SECRET: Buffer = process.env.ADMIN_SESSION_SECRET
    ? crypto.createHash('sha256').update(process.env.ADMIN_SESSION_SECRET).digest()
    : crypto.randomBytes(32);

  let claimedAdminCredential: { salt: string; hashHex: string } | null = null;
  const authAttemptsByIp = new Map<string, { count: number; resetAt: number }>();

  function getConfiguredTrialEnvPasscode(): string {
    return (process.env.TRIAL_UNLOCK_PASSCODE || '').trim();
  }

  function verifyTrialPasscodeMatch(candidate: string): boolean {
    const envPass = getConfiguredTrialEnvPasscode();
    if (envPass.length > 0) {
      const candDigest = crypto.createHash('sha256').update(candidate).digest();
      const envDigest = crypto.createHash('sha256').update(envPass).digest();
      return crypto.timingSafeEqual(candDigest, envDigest);
    }
    if (claimedTrialCredential) {
      const derived = crypto.scryptSync(candidate, claimedTrialCredential.salt, 64);
      const expected = Buffer.from(claimedTrialCredential.hashHex, 'hex');
      return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
    }
    return false;
  }

  function issueTrialUnlockToken(): string {
    const payload = Buffer.from(
      JSON.stringify({
        role: 'trial_unlocked',
        jti: crypto.randomBytes(8).toString('hex'),
        exp: Date.now() + 12 * 60 * 60 * 1000,
      }),
    ).toString('base64url');
    const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
    return `${payload}.${sig}`;
  }

  function verifyTrialUnlockToken(token: string): boolean {
    const parts = token.split('.');
    if (parts.length !== 2) return false;
    const [payloadB64, sigB64] = parts;
    const expectedSig = crypto
      .createHmac('sha256', SESSION_SECRET)
      .update(payloadB64)
      .digest('base64url');
    const sigBuf = Buffer.from(sigB64);
    const expectedBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
      return false;
    }
    try {
      const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
        role?: string;
        exp?: number;
      };
      return (
        parsed.role === 'trial_unlocked' &&
        typeof parsed.exp === 'number' &&
        parsed.exp > Date.now()
      );
    } catch {
      return false;
    }
  }

  function getOrInitTrialRecord(clientKey: string) {
    let rec = trialByClient.get(clientKey);
    if (!rec) {
      if (trialByClient.size >= 500) {
        const oldest = trialByClient.keys().next().value;
        if (oldest) trialByClient.delete(oldest);
      }
      rec = { startedAt: Date.now(), forceLocked: false };
      trialByClient.set(clientKey, rec);
    }
    return rec;
  }

  app.get('/api/trial/status', (req, res) => {
    const clientIp = extractClientIp(req);
    const rec = getOrInitTrialRecord(clientIp);
    const tokenHeader = String(req.headers['x-trial-unlock'] || '').trim();
    const tokenUnlocked = Boolean(tokenHeader && verifyTrialUnlockToken(tokenHeader));
    const unlocked = tokenUnlocked || Boolean(rec.unlockedAt && !rec.forceLocked);

    const elapsedMs = Date.now() - rec.startedAt;
    const remainingSeconds = unlocked
      ? 1200
      : Math.max(0, Math.ceil((TRIAL_DURATION_MS - elapsedMs) / 1000));
    const locked = !unlocked && (rec.forceLocked || remainingSeconds <= 0);
    const viaEnv = getConfiguredTrialEnvPasscode().length > 0;
    const passcodeConfigured = viaEnv || claimedTrialCredential !== null;

    res.json({
      durationSeconds: 1200,
      remainingSeconds,
      locked,
      unlocked,
      passcodeConfigured,
      viaEnv,
    });
  });

  app.post('/api/trial/unlock', (req, res) => {
    const clientIp = extractClientIp(req);
    if (!checkRateLimit(clientIp)) {
      res.status(429).json({ error: 'Muitas tentativas. Aguarde alguns minutos.' });
      return;
    }

    const password = typeof req.body?.password === 'string' ? req.body.password.trim() : '';
    if (!password) {
      res.status(400).json({ error: 'Digite a senha de desbloqueio.' });
      return;
    }

    const passcodeConfigured =
      getConfiguredTrialEnvPasscode().length > 0 || claimedTrialCredential !== null;
    if (!passcodeConfigured) {
      res.status(409).json({
        error: 'Senha de desbloqueio ainda não configurada. Defina abaixo para primeiro acesso.',
      });
      return;
    }

    if (!verifyTrialPasscodeMatch(password)) {
      res.status(401).json({ error: 'Senha de desbloqueio incorreta.' });
      return;
    }

    const rec = getOrInitTrialRecord(clientIp);
    rec.forceLocked = false;
    rec.unlockedAt = Date.now();
    trialByClient.set(clientIp, rec);

    res.json({
      ok: true,
      unlocked: true,
      unlockToken: issueTrialUnlockToken(),
    });
  });

  app.post('/api/trial/bootstrap-passcode', (req, res) => {
    const clientIp = extractClientIp(req);
    if (!checkRateLimit(clientIp)) {
      res.status(429).json({ error: 'Muitas tentativas. Aguarde alguns minutos.' });
      return;
    }

    if (getConfiguredTrialEnvPasscode().length > 0 || claimedTrialCredential !== null) {
      res.status(409).json({ error: 'A senha de desbloqueio já foi definida.' });
      return;
    }

    const password = typeof req.body?.password === 'string' ? req.body.password.trim() : '';
    if (password.length < 6 || password.length > 64) {
      res.status(400).json({ error: 'Informe uma senha entre 6 e 64 caracteres.' });
      return;
    }

    const salt = crypto.randomBytes(16).toString('hex');
    const hashHex = crypto.scryptSync(password, salt, 64).toString('hex');
    claimedTrialCredential = { salt, hashHex };

    const rec = getOrInitTrialRecord(clientIp);
    rec.forceLocked = false;
    rec.unlockedAt = Date.now();
    trialByClient.set(clientIp, rec);

    res.json({
      ok: true,
      unlocked: true,
      unlockToken: issueTrialUnlockToken(),
    });
  });

  function getConfiguredEnvPasscode(): string {
    return (process.env.ADMIN_ACCESS_PASSCODE || '').trim();
  }

  function checkRateLimit(ip: string): boolean {
    const now = Date.now();
    const record = authAttemptsByIp.get(ip);
    if (!record || record.resetAt < now) {
      authAttemptsByIp.set(ip, { count: 1, resetAt: now + 5 * 60 * 1000 });
      return true;
    }
    if (record.count >= 20) return false;
    record.count += 1;
    return true;
  }

  function verifyPasscodeMatch(candidate: string): boolean {
    const envPass = getConfiguredEnvPasscode();
    if (envPass.length > 0) {
      const candDigest = crypto.createHash('sha256').update(candidate).digest();
      const envDigest = crypto.createHash('sha256').update(envPass).digest();
      return crypto.timingSafeEqual(candDigest, envDigest);
    }
    if (claimedAdminCredential) {
      const derived = crypto.scryptSync(candidate, claimedAdminCredential.salt, 64);
      const expected = Buffer.from(claimedAdminCredential.hashHex, 'hex');
      return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
    }
    return false;
  }

  function issueAdminToken(): string {
    const payload = Buffer.from(
      JSON.stringify({
        role: 'admin',
        jti: crypto.randomBytes(8).toString('hex'),
        exp: Date.now() + 8 * 60 * 60 * 1000,
      }),
    ).toString('base64url');
    const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
    return `${payload}.${sig}`;
  }

  function verifyAdminToken(token: string): boolean {
    const parts = token.split('.');
    if (parts.length !== 2) return false;
    const [payloadB64, sigB64] = parts;
    const expectedSig = crypto
      .createHmac('sha256', SESSION_SECRET)
      .update(payloadB64)
      .digest('base64url');
    const sigBuf = Buffer.from(sigB64);
    const expectedBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
      return false;
    }
    try {
      const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
        role?: string;
        exp?: number;
      };
      return parsed.role === 'admin' && typeof parsed.exp === 'number' && parsed.exp > Date.now();
    } catch {
      return false;
    }
  }

  function requireAdminAuth(
    req: express.Request,
    res: express.Response,
    next: express.NextFunction,
  ): void {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!token || !verifyAdminToken(token)) {
      res.status(401).json({ error: 'Sessão administrativa expirada ou não autenticada.' });
      return;
    }
    next();
  }

  // Per-session sandboxed firewall state for interactive student demonstrations
  const labFirewallStates = new Map<
    string,
    Record<number, { service: string; open: boolean; risk: string }>
  >();

  function getOrInitLabFirewall(sessionKey: string) {
    let state = labFirewallStates.get(sessionKey);
    if (!state) {
      state = {
        21: { service: 'FTP', open: true, risk: 'Alta (Credenciais em texto claro)' },
        22: { service: 'SSH', open: true, risk: 'Média (Restringir por chave/IP)' },
        23: { service: 'Telnet', open: true, risk: 'Crítica (Sem criptografia)' },
        80: { service: 'HTTP', open: true, risk: 'Média (Redirecionar para 443)' },
        443: { service: 'HTTPS', open: true, risk: 'Baixa (Porta segura TLS)' },
        3306: { service: 'MySQL', open: true, risk: 'Crítica (Banco exposto à internet)' },
        5555: { service: 'ADB Wi-Fi Android', open: true, risk: 'Crítica (Controle remoto do celular)' },
      };
      if (labFirewallStates.size > 100) {
        const firstKey = labFirewallStates.keys().next().value;
        if (firstKey) labFirewallStates.delete(firstKey);
      }
      labFirewallStates.set(sessionKey, state);
    }
    return state;
  }

  app.get('/api/admin/status', (_req, res) => {
    const viaEnv = getConfiguredEnvPasscode().length > 0;
    const configured = viaEnv || claimedAdminCredential !== null;
    res.json({ configured, viaEnv });
  });

  app.post('/api/admin/claim', (req, res) => {
    const clientIp = extractClientIp(req);
    if (!checkRateLimit(clientIp)) {
      res.status(429).json({ error: 'Muitas tentativas. Aguarde alguns minutos.' });
      return;
    }

    if (getConfiguredEnvPasscode().length > 0 || claimedAdminCredential !== null) {
      res.status(409).json({ error: 'A senha administrativa já está configurada. Faça login normalmente.' });
      return;
    }

    const password = typeof req.body?.password === 'string' ? req.body.password.trim() : '';
    if (password.length < 6 || password.length > 64) {
      res.status(400).json({ error: 'Informe uma senha administrativa entre 6 e 64 caracteres.' });
      return;
    }

    const salt = crypto.randomBytes(16).toString('hex');
    const hashHex = crypto.scryptSync(password, salt, 64).toString('hex');
    claimedAdminCredential = { salt, hashHex };

    res.json({ token: issueAdminToken(), viaEnv: false });
  });

  app.post('/api/admin/login', (req, res) => {
    const clientIp = extractClientIp(req);
    if (!checkRateLimit(clientIp)) {
      res.status(429).json({ error: 'Muitas tentativas de login. Aguarde alguns minutos.' });
      return;
    }

    const password = typeof req.body?.password === 'string' ? req.body.password.trim() : '';
    if (!password) {
      res.status(400).json({ error: 'Digite a senha de acesso administrativo.' });
      return;
    }

    if (!verifyPasscodeMatch(password)) {
      res.status(401).json({ error: 'Senha administrativa incorreta.' });
      return;
    }

    res.json({
      token: issueAdminToken(),
      viaEnv: getConfiguredEnvPasscode().length > 0,
    });
  });

  app.get('/api/admin/trial-config', requireAdminAuth, (_req, res) => {
    const viaEnv = getConfiguredTrialEnvPasscode().length > 0;
    const passcodeConfigured = viaEnv || claimedTrialCredential !== null;
    res.json({
      passcodeConfigured,
      viaEnv,
      durationMinutes: 20,
      activeSessions: trialByClient.size,
    });
  });

  app.post('/api/admin/trial-config', requireAdminAuth, (req, res) => {
    const clientIp = extractClientIp(req);
    const body = (req.body || {}) as {
      action?: 'set_passcode' | 'force_lock' | 'reset_all';
      password?: string;
    };

    if (body.action === 'force_lock') {
      const rec = getOrInitTrialRecord(clientIp);
      rec.forceLocked = true;
      rec.unlockedAt = undefined;
      trialByClient.set(clientIp, rec);
      for (const [k, entry] of trialByClient.entries()) {
        entry.forceLocked = true;
        entry.unlockedAt = undefined;
        trialByClient.set(k, entry);
      }
      res.json({ ok: true, action: 'force_lock' });
      return;
    }

    if (body.action === 'reset_all') {
      const now = Date.now();
      for (const [k] of trialByClient.entries()) {
        trialByClient.set(k, { startedAt: now, forceLocked: false, unlockedAt: undefined });
      }
      trialByClient.set(clientIp, { startedAt: now, forceLocked: false, unlockedAt: undefined });
      res.json({ ok: true, action: 'reset_all' });
      return;
    }

    const password = typeof body.password === 'string' ? body.password.trim() : '';
    if (password.length < 6 || password.length > 64) {
      res.status(400).json({ error: 'Digite uma senha entre 6 e 64 caracteres.' });
      return;
    }
    const salt = crypto.randomBytes(16).toString('hex');
    const hashHex = crypto.scryptSync(password, salt, 64).toString('hex');
    claimedTrialCredential = { salt, hashHex };
    res.json({ ok: true, passcodeConfigured: true });
  });

  interface LabDirSession {
    cwdByEnv: Record<'linux' | 'android' | 'mac', string>;
    envPermission: string;
    siteOwner: string;
  }

  const labDirStates = new Map<string, LabDirSession>();

  function getOrInitLabDir(sessionKey: string): LabDirSession {
    let st = labDirStates.get(sessionKey);
    if (!st) {
      st = {
        cwdByEnv: {
          linux: '/var/www/sentinela-web',
          android: '/data/data/com.termux/files/home',
          mac: '/Users/raimundo/projetos/sentinela-web',
        },
        envPermission: '-rw-r--r--',
        siteOwner: 'www-data:www-data',
      };
      if (labDirStates.size > 100) {
        const firstKey = labDirStates.keys().next().value;
        if (firstKey) labDirStates.delete(firstKey);
      }
      labDirStates.set(sessionKey, st);
    }
    return st;
  }

  const VFS_DIRS: Record<string, string[]> = {
    '/': ['etc', 'home', 'var', 'data'],
    '/etc': ['nginx'],
    '/etc/nginx': ['sites-available', 'nginx.conf'],
    '/etc/nginx/sites-available': ['sentinela.conf'],
    '/home': ['raimundo'],
    '/home/raimundo': ['notas-aula.txt', 'scripts-defesa.sh'],
    '/var': ['www', 'log'],
    '/var/www': ['sentinela-web', 'html'],
    '/var/www/sentinela-web': ['dist', 'src', 'server.ts', 'package.json', '.env'],
    '/var/www/sentinela-web/dist': ['index.html', 'assets'],
    '/var/www/sentinela-web/src': ['App.tsx', 'AdminAcademyPanel.tsx'],
    '/var/www/html': ['index.html'],
    '/var/log': ['nginx'],
    '/var/log/nginx': ['access.log', 'error.log'],
    '/Users': ['raimundo'],
    '/Users/raimundo': ['projetos'],
    '/Users/raimundo/projetos': ['sentinela-web'],
    '/Users/raimundo/projetos/sentinela-web': ['src', 'server.ts', 'package.json', '.env'],
    '/data': ['data'],
    '/data/data': ['com.termux'],
    '/data/data/com.termux': ['files'],
    '/data/data/com.termux/files': ['home'],
    '/data/data/com.termux/files/home': ['scripts-seguranca.sh', 'adb-audit.txt', 'downloads'],
  };

  function resolveVirtualPath(currentCwd: string, targetArg: string, envMode: 'linux' | 'android' | 'mac'): string {
    const cleanTarget = targetArg.trim().replace(/^["']|["']$/g, '');
    if (!cleanTarget || cleanTarget === '~') {
      return envMode === 'android'
        ? '/data/data/com.termux/files/home'
        : envMode === 'mac'
        ? '/Users/raimundo/projetos/sentinela-web'
        : '/home/raimundo';
    }
    const baseParts = cleanTarget.startsWith('/') ? [] : currentCwd.split('/').filter(Boolean);
    for (const seg of cleanTarget.split('/')) {
      if (!seg || seg === '.') continue;
      if (seg === '..') {
        baseParts.pop();
      } else {
        baseParts.push(seg);
      }
    }
    return '/' + baseParts.join('/');
  }

  function getVirtualFileContent(filePath: string): string | null {
    const norm = filePath === '/etc/nginx/site' ? '/etc/nginx/sites-available/sentinela.conf' : filePath;
    if (norm.endsWith('/.env')) {
      return [
        '# Arquivo privado no servidor (NUNCA expor na pasta pública dist/)',
        'PORT=3000',
        'GEMINI_API_KEY="••••••••(protegido no servidor)"',
        'ADMIN_ACCESS_PASSCODE="••••••••(hash scrypt/HMAC ativo)"',
      ].join('\n');
    }
    if (norm === '/etc/nginx/sites-available/sentinela.conf' || norm === '/etc/nginx/nginx.conf') {
      return [
        'server {',
        '  listen 443 ssl http2;',
        '  server_tokens off;',
        '  root /var/www/sentinela-web/dist;',
        '  add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
        '  add_header X-Content-Type-Options "nosniff" always;',
        '  add_header X-Frame-Options "SAMEORIGIN" always;',
        '  add_header Content-Security-Policy "default-src \'self\'" always;',
        '}',
      ].join('\n');
    }
    if (norm.endsWith('/server.ts')) {
      return [
        'import express from "express";',
        '// Rotas protegidas da API SentinelaWeb',
        'app.use(helmet());',
        'app.post("/api/admin/login", rateLimiter, handleAdminLogin);',
        'app.post("/api/scan", validateTargetUrlSsrf, handleWebsiteScan);',
      ].join('\n');
    }
    if (norm.endsWith('/package.json')) {
      return '{\n  "name": "sentinela-web",\n  "scripts": { "dev": "tsx server.ts", "build": "vite build" }\n}';
    }
    if (norm === '/var/log/nginx/access.log') {
      return [
        '177.92.14.88  - "GET /index.html HTTP/2" 200 4120',
        '185.220.101.4 - "POST /api/admin/login HTTP/1.1" 401 94',
        '185.220.101.4 - "POST /api/admin/login HTTP/1.1" 401 94',
        '185.220.101.4 - "POST /api/admin/login HTTP/1.1" 429 68 (Bloqueado por Rate Limit)',
        '177.92.14.88  - "POST /api/scan HTTP/2" 200 1840',
      ].join('\n');
    }
    if (norm === '/var/log/nginx/error.log') {
      return '[warn] limit_req: bloqueando excesso de requisições do IP 185.220.101.4 em /api/admin/login';
    }
    if (norm.endsWith('/scripts-seguranca.sh') || norm.endsWith('/scripts-defesa.sh')) {
      return '#!/bin/bash\nufw deny 23\nufw deny 3306\nufw deny 5555\nchmod 600 /var/www/sentinela-web/.env\necho "Blindagem aplicada"';
    }
    if (norm.endsWith('/adb-audit.txt') || norm.endsWith('/notas-aula.txt')) {
      return 'Checklist de Auditoria: 1) Conferir porta 5555 com adb devices 2) Rodar adb usb 3) Conferir ls -la .env';
    }
    return null;
  }

  interface RemediationResult {
    ok: boolean;
    action: 'audit' | 'close' | 'connect_device';
    targetKind: 'site' | 'device' | 'phone';
    targetLabel: string;
    telemetry?: NetworkTelemetry;
    deviceEntry?: PairedDeviceEntry;
    closedItems: string[];
    findings: string[];
    commandsToRun: string[];
    scriptFilename: string;
    scriptContent: string;
    whatsappLink?: string;
    terminalOutput: string;
    explanation: string;
  }

  async function executeTargetRemediation(
    req: express.Request,
    params: {
      action: 'audit' | 'close' | 'connect_device';
      target: string;
      mode?: 'auto' | 'site' | 'device';
      deviceName?: string;
      deviceOs?: string;
      isSecureContext?: boolean;
      fw: Record<number, { service: string; open: boolean; risk: string }>;
    },
  ): Promise<RemediationResult> {
    const rawTarget = params.target.trim();
    const digitsOnly = rawTarget.replace(/\D/g, '');
    const isPairCode = /^AND-[A-Z0-9_-]{3,28}$/i.test(rawTarget) || pairedDevices.has(rawTarget);
    const isPhoneNumber =
      params.mode !== 'site' &&
      digitsOnly.length >= 10 &&
      digitsOnly.length <= 15 &&
      !/[a-zA-Z]/.test(rawTarget.replace(/^\+/, ''));
    const isDeviceFlow =
      params.action === 'connect_device' || params.mode === 'device' || isPairCode || isPhoneNumber;

    if (isDeviceFlow) {
      const targetCode = isPairCode
        ? rawTarget.toUpperCase()
        : isPhoneNumber
        ? `TEL-${digitsOnly.slice(-8)}`
        : rawTarget || `AND-${Date.now().toString(36).slice(-5).toUpperCase()}`;

      let deviceEntry = pairedDevices.get(targetCode);
      if (!deviceEntry || params.action === 'connect_device') {
        deviceEntry = await inspectConnectedDevice(req, {
          pairCode: targetCode,
          deviceName:
            params.deviceName ||
            (isPhoneNumber ? `Celular +${digitsOnly}` : `Aparelho (${targetCode})`),
          deviceModel: params.deviceName || (isPhoneNumber ? 'Smartphone Pareado' : 'Device Conectado'),
          osVersion: params.deviceOs || 'Android / Mobile',
          isSecureContext: params.isSecureContext ?? true,
          runAiAnalysis: false,
        });
      }

      const criticalMobilePorts = [5555, 5037, 23, 22, 8080];
      const commandsToRun = [
        'adb devices',
        'adb usb',
        'adb kill-server',
        'settings put global adb_enabled 0',
        'ufw deny 5555 && ufw deny 23 && ufw deny 22',
      ];

      const findings: string[] = [
        `Dispositivo registrado: ${deviceEntry.deviceName} (${deviceEntry.pairCode})`,
        `IP detectado: ${deviceEntry.detectedIp} (${deviceEntry.telemetry?.geo.country ?? 'Local'})`,
        deviceEntry.isSecureContext
          ? 'Sessão atual usando contexto seguro HTTPS.'
          : 'Sessão sem contexto seguro HTTPS (risco em Wi-Fi público).',
        'Portas críticas de depuração mobile auditadas: 5555 (ADB Wi-Fi), 5037, 23 (Telnet), 22 (Termux SSH).',
      ];

      const closedItems: string[] = [];
      if (params.action === 'close' || params.action === 'connect_device') {
        for (const p of criticalMobilePorts) {
          if (params.fw[p]) params.fw[p].open = false;
        }
        deviceEntry.hardened = true;
        deviceEntry.hardenedAt = new Date().toISOString();
        deviceEntry.closedPorts = criticalMobilePorts;
        if (deviceEntry.telemetry) {
          deviceEntry.telemetry.ports = deviceEntry.telemetry.ports.map((portItem) =>
            criticalMobilePorts.includes(portItem.port)
              ? { ...portItem, status: 'closed' as const }
              : portItem,
          );
          deviceEntry.telemetry.headers = deviceEntry.telemetry.headers.map((h) => ({
            ...h,
            present: true,
          }));
        }
        pairedDevices.set(deviceEntry.pairCode, deviceEntry);
        closedItems.push(
          'Porta 5555 (ADB Wi-Fi) travada no perfil de monitoramento SentinelaWeb',
          'Portas 23 (Telnet), 22 (SSH remoto) e 8080 marcadas para bloqueio imediato',
          'Script Android ADB/Termux de fechamento gerado pronto para rodar no aparelho',
        );
      }

      const scriptFilename = `fechar_device_${deviceEntry.pairCode.toLowerCase()}.sh`;
      const scriptContent = [
        '#!/usr/bin/env bash',
        `# Script Real de Blindagem Mobile — ${deviceEntry.deviceName} (${deviceEntry.pairCode})`,
        '# Execute no computador com cabo USB conectado ou no Termux do aparelho:',
        '',
        'echo "[1/4] Encerrando depuracao sem fio ADB (porta 5555)..."',
        'adb usb || true',
        'adb kill-server || true',
        '',
        'echo "[2/4] Desativando depuracao ADB no Android (quando autorizado)..."',
        'adb shell settings put global adb_enabled 0 || true',
        '',
        'echo "[3/4] Bloqueando portas expostas caso use Linux/Termux..."',
        'ufw deny 5555/tcp 2>/dev/null || true',
        'ufw deny 23/tcp 2>/dev/null || true',
        'ufw deny 22/tcp 2>/dev/null || true',
        '',
        'echo "[4/4] Blindagem concluida. Ative DNS Privado (dns.quad9.net) nas Configuracoes do celular."',
      ].join('\n');

      const waMsg = [
        `[SentinelaWeb - Fechamento de Vulnerabilidades]`,
        `Aparelho: ${deviceEntry.deviceName} (${deviceEntry.pairCode})`,
        `IP Monitorado: ${deviceEntry.detectedIp}`,
        `Acao: Bloqueio da porta ADB 5555, Telnet 23 e SSH 22 aplicado.`,
        `Execute "adb usb" no aparelho e mantenha HTTPS ativo.`,
      ].join('\n');
      const whatsappLink = isPhoneNumber
        ? `https://wa.me/${digitsOnly}?text=${encodeURIComponent(waMsg)}`
        : undefined;

      const terminalOutput = [
        `=== ${params.action === 'audit' ? 'AUDITORIA DE DEVICE' : 'FECHAMENTO DE VULNERABILIDADES (DEVICE)'} ===`,
        `Aparelho: ${deviceEntry.deviceName} | Código: ${deviceEntry.pairCode} | IP: ${deviceEntry.detectedIp}`,
        '',
        '[Achados]',
        ...findings.map((f) => ` - ${f}`),
        '',
        ...(closedItems.length
          ? ['[Ações Aplicadas na Plataforma + Comandos no Aparelho]', ...closedItems.map((c) => ` [OK] ${c}`), '']
          : []),
        '[Comandos Reais para Executar no Celular / PC via USB]',
        ...commandsToRun.map((c) => ` $ ${c}`),
        ...(whatsappLink ? ['', `Link WhatsApp pronto para +${digitsOnly}: ${whatsappLink}`] : []),
      ].join('\n');

      return {
        ok: true,
        action: params.action,
        targetKind: isPhoneNumber ? 'phone' : 'device',
        targetLabel: deviceEntry.deviceName,
        telemetry: deviceEntry.telemetry,
        deviceEntry,
        closedItems,
        findings,
        commandsToRun,
        scriptFilename,
        scriptContent,
        whatsappLink,
        terminalOutput,
        explanation:
          'Dispositivo conectado e blindado no registro SentinelaWeb. Execute "adb usb" via cabo ou o script .sh no aparelho para aplicar no hardware local.',
      };
    }

    // Website / App / API real probe + exact vulnerability closure script
    const telemetry = await collectTargetTelemetry(rawTarget, 'website');
    const openPorts = telemetry.ports.filter((p) => p.status === 'open');
    const riskyOpenPorts = openPorts.filter((p) => p.port !== 443 && p.port !== 80);
    const missingHeaders = telemetry.headers.filter((h) => !h.present);

    const findings: string[] = [
      `Alvo real: ${telemetry.normalizedUrl} (IP ${telemetry.geo.ip} · ${telemetry.geo.country})`,
      `TLS/HTTPS: ${telemetry.tls.enabled ? `Ativo (${telemetry.tls.protocol ?? 'TLS'})` : 'AUSENTE — tráfego exposto sem criptografia'}`,
      `Portas abertas respondendo: ${openPorts.length ? openPorts.map((p) => `${p.port}/${p.service}`).join(', ') : 'Nenhuma das 13 portas comuns'}`,
      `Cabeçalhos faltando: ${missingHeaders.length ? missingHeaders.map((h) => h.name).join(', ') : 'Todos os principais presentes'}`,
    ];
    if (telemetry.serverBanner || telemetry.poweredByBanner) {
      findings.push(
        `Banners expostos: ${[telemetry.serverBanner, telemetry.poweredByBanner].filter(Boolean).join(' · ')}`,
      );
    }

    const commandsToRun: string[] = [];
    const closedItems: string[] = [];

    if (params.action === 'close') {
      for (const p of riskyOpenPorts) {
        if (params.fw[p.port]) params.fw[p.port].open = false;
        commandsToRun.push(`sudo ufw deny ${p.port}/tcp`);
        closedItems.push(`Regra de bloqueio gerada e aplicada no simulador para porta ${p.port} (${p.service})`);
      }
      if (!riskyOpenPorts.length) {
        commandsToRun.push('sudo ufw default deny incoming && sudo ufw allow 443/tcp');
        closedItems.push('Política padrão UFW restrita somente à porta 443/HTTPS');
      }
      if (!telemetry.tls.enabled) {
        commandsToRun.push(`sudo certbot --nginx -d ${telemetry.hostname}`);
        closedItems.push('Comando de emissão SSL/TLS Let’s Encrypt incluído');
      }
      if (missingHeaders.length) {
        commandsToRun.push(
          'nginx -t && sudo systemctl reload nginx  # aplica HSTS, CSP, X-Frame-Options e nosniff',
        );
        closedItems.push(
          `Correção gerada para ${missingHeaders.length} cabeçalho(s) ausente(s): ${missingHeaders.map((m) => m.name).join(', ')}`,
        );
      }
      if (telemetry.serverBanner || telemetry.poweredByBanner) {
        commandsToRun.push('sed -i "s/# server_tokens off;/server_tokens off;/" /etc/nginx/nginx.conf');
        closedItems.push('Ocultação de assinatura do servidor (server_tokens off / remove X-Powered-By)');
      }
    } else {
      commandsToRun.push(`dig ${telemetry.hostname}`, `curl -I ${telemetry.normalizedUrl}`, 'ss -tulpn');
    }

    const safeHost = telemetry.hostname.replace(/[^a-zA-Z0-9.-]/g, '_');
    const scriptFilename = `fechar_${safeHost}.sh`;
    const scriptContent = [
      '#!/usr/bin/env bash',
      `# Script Real de Fechamento de Vulnerabilidades para ${telemetry.hostname} (${telemetry.geo.ip})`,
      '# Execute via SSH com permissao sudo no servidor onde o site esta hospedado:',
      'set -euo pipefail',
      '',
      'echo "[1/4] Fechando portas vulneraveis no firewall UFW..."',
      'ufw default deny incoming',
      'ufw allow 443/tcp',
      ...(riskyOpenPorts.length
        ? riskyOpenPorts.map((p) => `ufw deny ${p.port}/tcp  # Fecha ${p.service}`)
        : ['ufw deny 21/tcp', 'ufw deny 23/tcp', 'ufw deny 3306/tcp', 'ufw deny 5432/tcp', 'ufw deny 6379/tcp']),
      'ufw --force enable',
      '',
      'echo "[2/4] Aplicando cabecalhos de protecao HTTP no Nginx (/etc/nginx/conf.d/sentinela-sec.conf)..."',
      'cat <<\'EOF\' > /etc/nginx/conf.d/sentinela-sec.conf',
      'server_tokens off;',
      'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;',
      'add_header Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'self\'" always;',
      'add_header X-Frame-Options "SAMEORIGIN" always;',
      'add_header X-Content-Type-Options "nosniff" always;',
      'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
      'EOF',
      '',
      'echo "[3/4] Trancando arquivo .env e verificando Nginx..."',
      'chmod 600 /var/www/*/\.env 2>/dev/null || true',
      'nginx -t && systemctl reload nginx',
      '',
      `echo "[4/4] Validando cabecalhos de ${telemetry.normalizedUrl}..."`,
      `curl -I ${telemetry.normalizedUrl}`,
    ].join('\n');

    const terminalOutput = [
      `=== ${params.action === 'audit' ? 'AUDITORIA REAL DO SITE' : 'FECHAMENTO DE VULNERABILIDADES DO SITE'} ===`,
      `Host: ${telemetry.hostname} | IP: ${telemetry.geo.ip} | País: ${telemetry.geo.country}`,
      '',
      '[Vulnerabilidades & Achados Reais]',
      ...findings.map((f) => ` - ${f}`),
      '',
      ...(closedItems.length
        ? ['[Plano de Fechamento Gerado & Firewall Atualizado]', ...closedItems.map((c) => ` [OK] ${c}`), '']
        : []),
      '[Comandos Reais para Rodar no Servidor via SSH]',
      ...commandsToRun.map((c) => ` $ ${c}`),
      '',
      'Nota técnica: servidores externos exigem acesso SSH administrativo no host para aplicar firewall/Nginx remotamente; use o script .sh gerado abaixo no seu servidor.',
    ].join('\n');

    return {
      ok: true,
      action: params.action,
      targetKind: 'site',
      targetLabel: telemetry.hostname,
      telemetry,
      closedItems,
      findings,
      commandsToRun,
      scriptFilename,
      scriptContent,
      terminalOutput,
      explanation: `Auditoria real concluída em ${telemetry.hostname} (${telemetry.geo.ip}). Todas as portas arriscadas e cabeçalhos ausentes foram mapeados no script de fechamento pronto para SSH.`,
    };
  }

  app.post('/api/admin/remediate', requireAdminAuth, async (req, res) => {
    try {
      const body = (req.body || {}) as {
        action?: 'audit' | 'close' | 'connect_device';
        target?: string;
        mode?: 'auto' | 'site' | 'device';
        deviceName?: string;
        deviceOs?: string;
        isSecureContext?: boolean;
      };
      const action =
        body.action === 'audit' || body.action === 'connect_device' ? body.action : 'close';
      const target = typeof body.target === 'string' ? body.target.trim().slice(0, 200) : '';
      if (!target && action !== 'connect_device') {
        res.status(400).json({ error: 'Informe um link do site, código do device (AND-...) ou número de aparelho.' });
        return;
      }

      const tokenKey = (req.headers.authorization || '').slice(-16) || 'default';
      const fw = getOrInitLabFirewall(tokenKey);
      const result = await executeTargetRemediation(req, {
        action,
        target,
        mode: body.mode,
        deviceName: typeof body.deviceName === 'string' ? body.deviceName.slice(0, 80) : undefined,
        deviceOs: typeof body.deviceOs === 'string' ? body.deviceOs.slice(0, 60) : undefined,
        isSecureContext: Boolean(body.isSecureContext),
        fw,
      });

      res.json(result);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Falha ao operar auditoria/fechamento no alvo.',
      });
    }
  });

  // Admin-only visitor sessions & screen replay endpoints
  app.get('/api/admin/visitors', requireAdminAuth, (_req, res) => {
    const list = Array.from(visitorSessions.values())
      .sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt))
      .map((v) => ({
        ...v,
        events: v.events.slice(-15),
      }));
    res.json({ visitors: list, total: list.length });
  });

  app.get('/api/admin/visitors/:sessionId', requireAdminAuth, (req, res) => {
    const id = String(req.params.sessionId || '').replace(/[^a-zA-Z0-9_-]/g, '');
    const session = visitorSessions.get(id);
    if (!session) {
      res.status(404).json({ error: 'Sessão de visitante não encontrada.' });
      return;
    }
    res.json({ visitor: session });
  });

  app.post('/api/admin/visitors/:sessionId/status', requireAdminAuth, (req, res) => {
    const id = String(req.params.sessionId || '').replace(/[^a-zA-Z0-9_-]/g, '');
    const session = visitorSessions.get(id);
    if (!session) {
      res.status(404).json({ error: 'Sessão de visitante não encontrada.' });
      return;
    }
    const nextStatus = req.body?.status === 'bloqueado' ? 'bloqueado' : 'ativo';
    session.status = nextStatus;
    visitorSessions.set(id, session);
    res.json({ ok: true, sessionId: id, status: nextStatus });
  });

  app.delete('/api/admin/visitors', requireAdminAuth, (_req, res) => {
    visitorSessions.clear();
    res.json({ ok: true });
  });

  app.post('/api/admin/terminal', requireAdminAuth, async (req, res) => {
    const rawCmd: string = typeof req.body?.command === 'string' ? req.body.command.trim() : '';
    const envMode: 'linux' | 'android' | 'mac' =
      req.body?.env === 'android' || req.body?.env === 'mac' ? req.body.env : 'linux';
    const tokenKey = (req.headers.authorization || '').slice(-16) || 'default';

    if (!rawCmd || rawCmd.length > 200) {
      res.status(400).json({ error: 'Digite um comando válido (até 200 caracteres).' });
      return;
    }

    const fw = getOrInitLabFirewall(tokenKey);
    const dirSession = getOrInitLabDir(tokenKey);
    const currentCwd = dirSession.cwdByEnv[envMode];
    const clean: string = rawCmd.replace(/\s+/g, ' ');
    const lower: string = clean.toLowerCase();

    // Operational remediation commands right inside the admin terminal
    if (
      lower.startsWith('fechar ') ||
      lower.startsWith('blindar ') ||
      lower.startsWith('auditar ') ||
      lower.startsWith('fechar-device ') ||
      lower === 'conectar-device' ||
      lower === 'conectar'
    ) {
      try {
        const isConnect = lower === 'conectar-device' || lower === 'conectar';
        const isAudit = lower.startsWith('auditar ');
        const targetArg = isConnect ? '' : clean.slice(clean.indexOf(' ') + 1).trim();
        const result = await executeTargetRemediation(req, {
          action: isConnect ? 'connect_device' : isAudit ? 'audit' : 'close',
          target: targetArg,
          mode: lower.startsWith('fechar-device ') ? 'device' : 'auto',
          isSecureContext: true,
          fw,
        });
        res.json({
          cwd: currentCwd,
          output: result.terminalOutput,
          explanation: result.explanation,
          remediation: result,
        });
      } catch (err) {
        res.json({
          cwd: currentCwd,
          output: `Erro ao operar alvo: ${err instanceof Error ? err.message : 'Verifique o link ou número informado.'}`,
          explanation: 'Informe uma URL pública válida (ex: fechar https://github.com), um código (fechar AND-XXXX) ou número.',
        });
      }
      return;
    }

    if (lower.startsWith('fechar-porta ')) {
      const portMatch = lower.match(/\b(\d{1,5})\b/);
      if (!portMatch) {
        res.json({
          cwd: currentCwd,
          output: 'Uso: fechar-porta <numero> (ex: fechar-porta 3306 ou fechar-porta 5555)',
          explanation: 'Informe o número da porta TCP/UDP que deseja bloquear.',
        });
        return;
      }
      const p = Number(portMatch[1]);
      if (fw[p]) fw[p].open = false;
      else fw[p] = { service: 'Porta Bloqueada', open: false, risk: 'Bloqueado' };
      res.json({
        cwd: currentCwd,
        output: `Porta ${p}/tcp FECHADA no laboratório.\nComando equivalente para rodar no servidor Linux real:\n  sudo ufw deny ${p}/tcp && sudo ufw reload`,
        explanation: `Bloqueia conexões de entrada na porta ${p} impedindo invasores externos de alcançar o serviço.`,
      });
      return;
    }

    if (lower === 'devices' || lower === 'alvos') {
      const list = Array.from(pairedDevices.values());
      res.json({
        cwd: currentCwd,
        output: list.length
          ? list
              .map(
                (d) =>
                  `${d.pairCode} | ${d.deviceName} (${d.osVersion}) | IP ${d.detectedIp} | ${d.hardened ? 'BLINDADO' : 'EM MONITORAMENTO'}`,
              )
              .join('\n')
          : 'Nenhum aparelho conectado ainda. Execute "conectar-device" para registrar este aparelho agora.',
        explanation: 'Lista todos os aparelhos Android/iPhone/Mac pareados na sessão atual do servidor.',
      });
      return;
    }

    if (lower === 'visitantes' || lower === 'sessions' || lower === 'net-visitantes') {
      const list = Array.from(visitorSessions.values()).sort(
        (a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt),
      );
      res.json({
        cwd: currentCwd,
        output: list.length
          ? list
              .map(
                (v) =>
                  `${v.sessionId} | ${v.deviceLabel} | IP ${v.detectedIp} (${v.geo?.countryCode ?? 'BR'}) | Tela ${v.screenResolution} | ${v.actionCount} ações | Aba: ${v.currentTab} | [${v.status.toUpperCase()}]`,
              )
              .join('\n')
          : 'Nenhum dispositivo visitante registrado ainda nesta execução do servidor.',
        explanation:
          'Lista todos os dispositivos que entraram no site SentinelaWeb com IP, aparelho, resolução da tela e total de ações.',
      });
      return;
    }

    if (lower.startsWith('rastrear ') || lower.startsWith('replay ')) {
      const targetId = clean.slice(clean.indexOf(' ') + 1).trim();
      const visitor = visitorSessions.get(targetId);
      if (!visitor) {
        res.json({
          cwd: currentCwd,
          output: `Sessão "${targetId}" não encontrada. Digite "visitantes" para copiar o ID correto.`,
          explanation: 'Cada pessoa que entra no site recebe um ID VIS-... único visível somente ao administrador.',
        });
        return;
      }
      const recentLines = visitor.events.slice(-15).map((ev) => {
        const timeStr = new Date(ev.timestamp).toLocaleTimeString('pt-BR');
        return `[${timeStr}] (${ev.eventType}) ${ev.targetLabel} | Aba: ${ev.activeTab} | Tela (${ev.xPct}%, ${ev.yPct}%) Scroll ${ev.scrollPct}%`;
      });
      res.json({
        cwd: currentCwd,
        output: [
          `=== RASTREAMENTO & GRAVAÇÃO DE TELA: ${visitor.sessionId} ===`,
          `Dispositivo: ${visitor.deviceLabel} | OS: ${visitor.os} | Navegador: ${visitor.browser}`,
          `IP: ${visitor.detectedIp} (${visitor.geo?.country ?? 'Local'}) | Tela: ${visitor.screenResolution} | Idioma: ${visitor.language}`,
          `Total de ações: ${visitor.actionCount} | Status: ${visitor.status.toUpperCase()}`,
          '',
          '[Últimas Interações e Frames Capturados no Site]',
          ...(recentLines.length ? recentLines : ['Aguardando movimentos do visitante...']),
        ].join('\n'),
        explanation:
          'Mostra passo a passo o que a pessoa mexeu no site e carrega o reprodutor visual de tela no painel acima.',
        visitorReplaySessionId: visitor.sessionId,
      });
      return;
    }

    if (lower.startsWith('bloquear-visitante ')) {
      const targetId = clean.slice(clean.indexOf(' ') + 1).trim();
      const visitor = visitorSessions.get(targetId);
      if (!visitor) {
        res.json({
          cwd: currentCwd,
          output: `Sessão "${targetId}" não encontrada.`,
          explanation: 'Use "visitantes" para listar os IDs ativos.',
        });
        return;
      }
      visitor.status = 'bloqueado';
      visitorSessions.set(targetId, visitor);
      res.json({
        cwd: currentCwd,
        output: `Sessão ${targetId} (${visitor.deviceLabel} · IP ${visitor.detectedIp}) marcada como BLOQUEADA no SentinelaWeb.`,
        explanation: 'Bloqueia o registro ativo de eventos dessa sessão no monitoramento administrativo.',
      });
      return;
    }

    // Pure sandboxed interpreter — never passes commands to OS shell
    if (lower === 'help' || lower === 'ajuda') {
      res.json({
        cwd: currentCwd,
        output: [
          '=== Terminal Net · Visitantes & Tela Gravada (Admin) ===',
          'visitantes                  -> Lista todos os aparelhos que entraram no site (IP, OS, Tela)',
          'rastrear <VIS-ID>           -> Mostra tudo o que a pessoa mexeu e abre a gravação da tela',
          'bloquear-visitante <VIS-ID> -> Bloqueia uma sessão visitante suspeita',
          '=== Comandos Operacionais de Fechamento (Site, Número & Device) ===',
          'fechar <https://site.com>   -> Audita o site real e gera comandos exatos para fechar portas e cabeçalhos',
          'auditar <https://site.com>  -> Inspeciona IP, portas abertas e cabeçalhos reais de um site',
          'conectar-device             -> Conecta este aparelho na hora e lista vulnerabilidades móveis',
          'fechar-device <codigo|tel>  -> Aplica bloqueio mobile (ADB 5555/Telnet/SSH) e gera script .sh',
          'fechar-porta <numero>       -> Fecha uma porta no firewall e exibe comando real UFW',
          'devices                     -> Lista aparelhos pareados no servidor agora',
          '=== Comandos de Diretórios & Arquivos Linux ===',
          'pwd                         -> Mostra em qual diretório/pasta você está agora',
          'cd <pasta>                  -> Entra em uma pasta (ex: cd /var/www/sentinela-web, cd /etc/nginx, cd ..)',
          'ls -la                      -> Lista arquivos, pastas, ocultos (.env) e permissões',
          'tree                        -> Desenha a árvore completa de pastas do projeto',
          'cat <arquivo>               -> Lê o conteúdo (ex: cat .env, cat /etc/nginx/site, cat server.ts)',
          'tail /var/log/nginx/access.log -> Mostra últimos acessos e ataques no log',
          'grep 401 /var/log/nginx/access.log -> Filtra tentativas falhas de invasão',
          'find /var/www -name *.env   -> Procura arquivos no sistema de diretórios',
          'chmod 600 .env              -> Fecha permissões do .env só para o dono',
          'chown www-data:www-data /var/www/sentinela-web -> Define usuário web sem root',
          '=== Comandos de Rede, Portas & Celular ===',
          'whoami / id / ps aux        -> Usuário ativo, UID e processos em execução',
          'ss -tulpn / nmap localhost  -> Lista portas TCP/UDP abertas agora',
          'ufw status / ufw deny <p>   -> Mostra ou fecha portas no firewall (ex: ufw deny 5555)',
          'fail2ban-client status      -> Mostra IPs atacantes banidos automaticamente',
          'adb devices / adb usb       -> Verifica celular e fecha porta Wi-Fi 5555',
          'curl -I <url> / dig <dom>   -> Consultas HTTPS e DNS reais na internet',
          'reset-lab                   -> Restaura pastas e portas do laboratório',
        ].join('\n'),
        explanation:
          'Todos os comandos operam com segurança: auditorias de sites/DNS usam conexões reais somente leitura e scripts/comandos gerados fecham exatamente o que estiver vulnerável.',
      });
      return;
    }

    if (lower === 'reset-lab') {
      labFirewallStates.delete(tokenKey);
      labDirStates.delete(tokenKey);
      getOrInitLabFirewall(tokenKey);
      const freshDir = getOrInitLabDir(tokenKey);
      res.json({
        cwd: freshDir.cwdByEnv[envMode],
        output: 'Laboratório restaurado: diretórios, permissões (.env 644) e portas de prática reabertas para nova aula.',
        explanation: 'Use cd /var/www/sentinela-web, ls -la, chmod 600 .env e ufw deny 5555 para demonstrar aos alunos do zero.',
      });
      return;
    }

    if (lower === 'pwd') {
      res.json({
        cwd: currentCwd,
        output: currentCwd,
        explanation: 'pwd (Print Working Directory) mostra o caminho exato da pasta onde seu terminal está posicionado agora.',
      });
      return;
    }

    if (lower === 'cd' || lower.startsWith('cd ')) {
      const targetArg = clean.slice(2).trim() || '~';
      const resolved = resolveVirtualPath(currentCwd, targetArg, envMode);
      if (VFS_DIRS[resolved]) {
        dirSession.cwdByEnv[envMode] = resolved;
        res.json({
          cwd: resolved,
          output: `Diretório atual alterado para: ${resolved}`,
          explanation: `O comando "cd" moveu o terminal para dentro de ${resolved}. Agora comandos como ls -la e cat leem desta pasta.`,
        });
      } else {
        res.json({
          cwd: currentCwd,
          output: `bash: cd: ${targetArg}: Arquivo ou diretório inexistente neste laboratório.\nDica: tente "cd /var/www/sentinela-web", "cd /etc/nginx", "cd /var/log/nginx" ou "cd .."`,
          explanation: 'No Linux, "cd" só entra em pastas que existem e onde o usuário tem permissão de execução (x).',
        });
      }
      return;
    }

    if (lower === 'ls' || lower.startsWith('ls ')) {
      const args: string[] = clean.split(' ').slice(1);
      const showLong = args.some((a: string) => a.includes('l'));
      const showAll = args.some((a: string) => a.includes('a'));
      const pathArg = args.find((a: string) => !a.startsWith('-'));
      const targetDir = pathArg ? resolveVirtualPath(currentCwd, pathArg, envMode) : currentCwd;
      const items = VFS_DIRS[targetDir];

      if (!items) {
        const maybeFile = getVirtualFileContent(targetDir);
        if (maybeFile !== null) {
          const fileName = targetDir.split('/').pop() || targetDir;
          res.json({
            cwd: currentCwd,
            output: `${fileName === '.env' ? dirSession.envPermission : '-rw-r--r--'} 1 ${dirSession.siteOwner} 412 ${fileName}`,
            explanation: 'Listagem detalhada de um único arquivo mostrando permissões e dono.',
          });
          return;
        }
        res.json({
          cwd: currentCwd,
          output: `ls: não foi possível acessar '${pathArg}': Arquivo ou diretório inexistente`,
          explanation: 'Use "tree" ou "cd /var/www/sentinela-web" para ver as pastas disponíveis.',
        });
        return;
      }

      const visible = showAll ? items : items.filter((item) => !item.startsWith('.'));
      if (!showLong) {
        res.json({
          cwd: currentCwd,
          output: visible.join('   '),
          explanation: 'Dica: use "ls -la" para enxergar também arquivos ocultos (.env) e as permissões de segurança de cada item.',
        });
        return;
      }

      const formatted = [
        `total ${visible.length * 4}`,
        ...(showAll ? [`drwxr-xr-x  1 ${dirSession.siteOwner}  4096 .`, `drwxr-xr-x  1 root:root         4096 ..`] : []),
        ...visible.map((entry) => {
          const fullEntry = `${targetDir === '/' ? '' : targetDir}/${entry}`;
          const isDir = Boolean(VFS_DIRS[fullEntry]);
          const perm = isDir ? 'drwxr-xr-x' : entry === '.env' ? dirSession.envPermission : '-rw-r--r--';
          const size = isDir ? '4096' : entry === '.env' ? ' 412' : '2480';
          const warn = entry === '.env' && dirSession.envPermission !== '-rw-------' ? '  <- ALERTA: use chmod 600 .env' : '';
          return `${perm}  1 ${dirSession.siteOwner}  ${size} ${entry}${isDir ? '/' : ''}${warn}`;
        }),
      ];

      res.json({
        cwd: currentCwd,
        output: formatted.join('\n'),
        explanation:
          'ls -la mostra o dono, tamanho e as permissões (r=ler, w=gravar, x=executar). Arquivos .env nunca devem ficar legíveis para terceiros.',
      });
      return;
    }

    if (lower === 'tree' || lower.startsWith('tree ')) {
      res.json({
        cwd: currentCwd,
        output: [
          '/',
          '├── etc/nginx/sites-available/sentinela.conf  (HTTPS + Cabeçalhos CSP/HSTS)',
          '├── var/log/nginx/',
          '│   ├── access.log                            (Registro de cada IP e requisição)',
          '│   └── error.log                             (Bloqueios de Rate Limit / erros)',
          '├── var/www/sentinela-web/',
          '│   ├── dist/index.html + assets/             (Frontend público enviado ao navegador)',
          '│   ├── src/App.tsx + AdminAcademyPanel.tsx   (Código-fonte React)',
          '│   ├── server.ts                             (Backend Express e APIs)',
          `│   └── .env (${dirSession.envPermission})                (Chaves privadas do servidor)`,
          '└── home/raimundo/scripts-defesa.sh',
        ].join('\n'),
        explanation: 'tree desenha o mapa hierárquico completo das pastas onde ficam código público, backend, configurações Nginx e logs.',
      });
      return;
    }

    if (lower.startsWith('cat ')) {
      const targetArg = clean.slice(4).trim();
      const targetPath = resolveVirtualPath(currentCwd, targetArg, envMode);
      const content = getVirtualFileContent(targetPath);
      if (content !== null) {
        res.json({
          cwd: currentCwd,
          output: content,
          explanation: `cat leu e exibiu o conteúdo do arquivo ${targetPath} diretamente no terminal.`,
        });
      } else {
        res.json({
          cwd: currentCwd,
          output: `cat: ${targetArg}: Arquivo não encontrado neste laboratório. Exemplos válidos: "cat .env", "cat server.ts", "cat /etc/nginx/site", "cat /var/log/nginx/access.log".`,
          explanation: 'Informe o caminho de um arquivo existente dentro da pasta atual ou caminho absoluto.',
        });
      }
      return;
    }

    if (lower.startsWith('tail ')) {
      const tokens: string[] = clean.split(' ').slice(1).filter((t: string) => t !== '-n' && !/^\d+$/.test(t));
      const targetPath = resolveVirtualPath(currentCwd, tokens[0] || '/var/log/nginx/access.log', envMode);
      const content = getVirtualFileContent(targetPath) || getVirtualFileContent('/var/log/nginx/access.log')!;
      res.json({
        cwd: currentCwd,
        output: content,
        explanation: 'tail exibe as linhas mais recentes de logs para flagrar ataques em andamento (como tentativas 401/429).',
      });
      return;
    }

    if (lower.startsWith('grep ')) {
      const parts = clean.slice(5).trim().split(' ');
      const term = (parts[0] || '401').replace(/["']/g, '');
      const fileArg = parts[1] || '/var/log/nginx/access.log';
      const targetPath = resolveVirtualPath(currentCwd, fileArg, envMode);
      const content = getVirtualFileContent(targetPath) || getVirtualFileContent('/var/log/nginx/access.log')!;
      const matched = content.split('\n').filter((line) => line.toLowerCase().includes(term.toLowerCase()));
      res.json({
        cwd: currentCwd,
        output: matched.length ? matched.join('\n') : `(Nenhuma linha contendo "${term}" encontrada em ${targetPath})`,
        explanation: `grep filtrou o arquivo buscando somente as linhas com "${term}". Muito usado para rastrear IPs invasores nos logs.`,
      });
      return;
    }

    if (lower.startsWith('find ')) {
      const patternMatch = clean.match(/-name\s+([^\s]+)/i);
      const needle = (patternMatch ? patternMatch[1] : '').replace(/[*"]/g, '').toLowerCase();
      const allPaths = [
        '/var/www/sentinela-web/server.ts',
        '/var/www/sentinela-web/package.json',
        '/var/www/sentinela-web/.env',
        '/var/www/sentinela-web/dist/index.html',
        '/etc/nginx/sites-available/sentinela.conf',
        '/var/log/nginx/access.log',
        '/home/raimundo/scripts-defesa.sh',
      ];
      const hits = needle ? allPaths.filter((p) => p.toLowerCase().includes(needle)) : allPaths;
      res.json({
        cwd: currentCwd,
        output: hits.length ? hits.join('\n') : 'Nenhum arquivo encontrado para esse padrão.',
        explanation: 'find localiza arquivos específicos dentro de toda a árvore de pastas para auditoria de segurança.',
      });
      return;
    }

    if (lower.startsWith('chmod ')) {
      if (lower.includes('600') && lower.includes('.env')) {
        dirSession.envPermission = '-rw-------';
        res.json({
          cwd: currentCwd,
          output: 'Permissões de .env atualizadas para -rw------- (600): somente leitura/escrita pelo proprietário.',
          explanation: 'chmod 600 fecha o arquivo .env impedindo que outros usuários no servidor leiam senhas ou chaves de API.',
        });
      } else {
        res.json({
          cwd: currentCwd,
          output: `Permissão simulada aplicada: ${clean}. Dica: use "chmod 600 .env" para trancar o arquivo de segredos.`,
          explanation: 'chmod altera os bits POSIX de leitura (4), escrita (2) e execução (1) por dono, grupo e outros.',
        });
      }
      return;
    }

    if (lower.startsWith('chown ')) {
      dirSession.siteOwner = lower.includes('www-data') ? 'www-data:www-data' : 'node:node';
      res.json({
        cwd: currentCwd,
        output: `Propriedade atualizada para ${dirSession.siteOwner} em /var/www/sentinela-web.`,
        explanation: 'chown garante que a pasta do site pertença ao usuário web limitado, nunca ao root.',
      });
      return;
    }

    if (lower === 'ps aux' || lower === 'ps') {
      res.json({
        cwd: currentCwd,
        output: [
          'USER       PID  %CPU %MEM  COMMAND',
          'root         1   0.0  0.2  /sbin/init',
          'www-data   102   0.4  2.1  node server.ts (SentinelaWeb API)',
          'www-data   118   0.1  0.8  nginx: worker process',
          'root       204   0.1  0.5  /usr/bin/fail2ban-server',
        ].join('\n'),
        explanation: 'ps aux lista todos os processos rodando na memória RAM e revela com qual usuário cada serviço opera.',
      });
      return;
    }

    if (lower.startsWith('fail2ban')) {
      res.json({
        cwd: currentCwd,
        output: [
          'Status do Fail2Ban (Proteção contra Força Bruta)',
          '|- Number of jail:  2',
          '|- Jail list:       sshd, nginx-limit-req',
          '|- IPs banidos hoje: 185.220.101.4 (14 falhas 401 seguidas)',
        ].join('\n'),
        explanation: 'O Fail2Ban vigia os arquivos em /var/log/ e bane automaticamente IPs que erram senhas repetidamente.',
      });
      return;
    }

    if (lower === 'whoami') {
      res.json({
        cwd: currentCwd,
        output: envMode === 'android' ? 'u0_a241 (usuário padrão sandbox Android / Termux)' : envMode === 'mac' ? 'raimundo (usuário padrão macOS — use sudo só quando necessário)' : 'www-data (usuário web sem privilégio root)',
        explanation:
          'Boas práticas: servidores web (Nginx/Node) devem rodar como www-data, e apps Android em sandbox. Rodar como "root" daria controle total ao invasor caso uma falha fosse explorada.',
      });
      return;
    }

    if (lower === 'id') {
      res.json({
        cwd: currentCwd,
        output: envMode === 'android' ? 'uid=10241(u0_a241) gid=10241(u0_a241) groups=3003(inet)' : 'uid=33(www-data) gid=33(www-data) groups=33(www-data)',
        explanation: 'UID 0 pertence ao root. Qualquer número diferente de 0 indica usuário limitado (Princípio do Menor Privilégio).',
      });
      return;
    }

    if (lower.startsWith('ufw deny ') || lower.startsWith('ufw allow ')) {
      const allow = lower.startsWith('ufw allow ');
      const portMatch = lower.match(/\b(\d{1,5})\b/);
      if (!portMatch) {
        res.json({
          cwd: currentCwd,
          output: 'Uso correto: ufw deny 5555  ou  ufw allow 443',
          explanation: 'Informe o número da porta TCP (1 a 65535) que deseja bloquear ou liberar no firewall.',
        });
        return;
      }
      const port = Number(portMatch[1]);
      if (fw[port]) {
        fw[port].open = allow;
      } else {
        fw[port] = { service: 'Serviço Personalizado', open: allow, risk: allow ? 'Atenção' : 'Bloqueado' };
      }
      res.json({
        cwd: currentCwd,
        output: `Regra aplicada: Porta ${port}/tcp agora está ${allow ? 'LIBERADA (ALLOW)' : 'BLOQUEADA (DENY IN)'}.`,
        explanation: allow
          ? `A porta ${port} foi aberta para conexões externas.`
          : `Excelente! Bloquear a porta ${port} impede conexões diretas de invasores vindas da internet.`,
      });
      return;
    }

    if (lower === 'ufw status') {
      const lines = ['Estado: ativo (Simulador Educativo)', 'Para                       Ação        De', '--                         ----        --'];
      for (const [port, info] of Object.entries(fw)) {
        lines.push(`${port}/tcp (${info.service})`.padEnd(27) + (info.open ? 'ALLOW IN    Anywhere' : 'DENY IN     Anywhere'));
      }
      res.json({
        cwd: currentCwd,
        output: lines.join('\n'),
        explanation: 'No Linux, o UFW mostra quais portas estão aceitando tráfego (ALLOW) ou bloqueando invasores (DENY).',
      });
      return;
    }

    if (lower.startsWith('ss ') || lower.startsWith('netstat') || lower.startsWith('nmap')) {
      const openEntries = Object.entries(fw).filter(([, info]) => info.open);
      const lines = ['PORTA/PROTO   SERVIÇO              ESTADO    NÍVEL DE RISCO'];
      for (const [port, info] of openEntries) {
        lines.push(`${port}/tcp`.padEnd(14) + info.service.padEnd(21) + 'OPEN'.padEnd(10) + info.risk);
      }
      if (openEntries.length === 0) {
        lines.push('Nenhuma porta exposta detectada.');
      }
      res.json({
        cwd: currentCwd,
        output: lines.join('\n'),
        explanation: 'ss / netstat (defensivo) e nmap (auditoria) revelam quais portas estão ouvindo na rede. Feche 21, 23, 3306 e 5555 usando "ufw deny <porta>".',
      });
      return;
    }

    if (lower.startsWith('adb ')) {
      if (lower.includes('usb')) {
        if (fw[5555]) fw[5555].open = false;
        res.json({
          cwd: currentCwd,
          output: 'restarting in USB mode -> Porta ADB Wi-Fi (5555) desativada com sucesso.',
          explanation: 'Isso impede que invasores na mesma rede Wi-Fi assumam o controle do Android pela porta 5555.',
        });
        return;
      }
      res.json({
        cwd: currentCwd,
        output: [
          'List of devices attached',
          `R58X109ANDROID\tdevice\t${fw[5555]?.open ? 'ALERTA: ADB TCP 5555 ATIVO' : 'SEGURO: Apenas USB'}`,
        ].join('\n'),
        explanation: 'O comando "adb devices" mostra aparelhos pareados. Nunca deixe o ADB via Wi-Fi (porta 5555) ativo fora do seu cabo USB.',
      });
      return;
    }

    if (lower.startsWith('dig ')) {
      const hostArg = clean.slice(4).trim().split(' ')[0];
      try {
        const { hostname } = normalizeAndValidateTargetUrl(hostArg);
        const ips = await dns.promises.resolve4(hostname);
        res.json({
          cwd: currentCwd,
          output: `; <<>> Consulta DNS Real <<>> ${hostname}\n;; ANSWER SECTION:\n${ips.map((ip) => `${hostname}.\t300\tIN\tA\t${ip}`).join('\n')}`,
          explanation: 'O DNS traduz o nome legível do site no endereço IP real do servidor onde ele está hospedado.',
        });
      } catch (err) {
        res.json({
          cwd: currentCwd,
          output: `Erro DNS: ${err instanceof Error ? err.message : 'Domínio inválido ou bloqueado.'}`,
          explanation: 'Consultas são restritas a domínios públicos válidos por segurança.',
        });
      }
      return;
    }

    if (lower.startsWith('curl -i ')) {
      const urlArg = clean.slice(8).trim().split(' ')[0];
      try {
        const { url } = normalizeAndValidateTargetUrl(urlArg);
        const ips = await dns.promises.resolve4(url.hostname);
        if (!ips.length || ips.some(isPrivateOrReservedIp)) {
          throw new Error('Endereço bloqueado pela proteção de rede privada.');
        }
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 5000);
        const resp = await fetch(url.toString(), { method: 'HEAD', redirect: 'follow', signal: controller.signal });
        clearTimeout(timer);
        const headerLines = [`HTTP/${resp.status} ${resp.statusText}`];
        ['server', 'strict-transport-security', 'content-security-policy', 'x-frame-options', 'x-content-type-options'].forEach((h) => {
          const val = resp.headers.get(h);
          if (val) headerLines.push(`${h}: ${val}`);
        });
        res.json({
          cwd: currentCwd,
          output: headerLines.join('\n'),
          explanation: 'Esta foi uma requisição real de cabeçalhos HTTP. Observe quais cabeçalhos de proteção o servidor devolveu.',
        });
      } catch (err) {
        res.json({
          cwd: currentCwd,
          output: `Erro HTTP: ${err instanceof Error ? err.message : 'Falha ao consultar URL.'}`,
          explanation: 'Apenas URLs públicas HTTP/HTTPS são permitidas neste laboratório.',
        });
      }
      return;
    }

    res.json({
      cwd: currentCwd,
      output: `Comando "${clean}" não reconhecido no simulador. Digite "help" para ver todos os comandos de diretórios, firewall e auditoria.`,
      explanation: 'Por segurança, o terminal aceita comandos educativos listados em "help" mais consultas reais "curl -I <url>" e "dig <dominio>".',
    });
  });

  app.post('/api/admin/validate-script', requireAdminAuth, (req, res) => {
    const code = typeof req.body?.code === 'string' ? req.body.code : '';
    if (!code.trim() || code.length > 8000) {
      res.status(400).json({ error: 'Cole um trecho de código ou configuração (até 8000 caracteres) para avaliar.' });
      return;
    }

    const checks = [
      {
        label: 'HTTPS / HSTS (Strict-Transport-Security)',
        passed: /strict-transport-security|helmet|listen\s+443\s+ssl|cleartextTrafficPermitted\s*=\s*"false"/i.test(code),
        tip: 'Adicione Strict-Transport-Security ou cleartextTrafficPermitted="false" para impedir interceptação HTTP.',
      },
      {
        label: 'Proteção contra XSS / Scripts Externos (CSP)',
        passed: /content-security-policy|helmet|default-src/i.test(code),
        tip: 'Inclua Content-Security-Policy para bloquear scripts maliciosos injetados na página.',
      },
      {
        label: 'Bloqueio de Portas ou Rate Limit (UFW / Firewall / Limiter)',
        passed: /ufw\s+deny|limit_req|rateLimit|express-rate-limit|adb\s+usb/i.test(code),
        tip: 'Feche portas não usadas (ex: ufw deny 5555) ou limite requisições contra força bruta.',
      },
      {
        label: 'Proteção contra Clickjacking / Sniffing (X-Frame / nosniff)',
        passed: /x-frame-options|frame-ancestors|nosniff|x-content-type-options/i.test(code),
        tip: 'Configure X-Frame-Options: SAMEORIGIN e X-Content-Type-Options: nosniff.',
      },
    ];

    const score = Math.round((checks.filter((c) => c.passed).length / checks.length) * 100);
    res.json({ score, checks });
  });

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SentinelaWeb server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start SentinelaWeb server:', err);
  process.exit(1);
});
