export type TargetType = 'website' | 'app_api' | 'mobile_device';

export type SeverityLevel = 'critica' | 'alta' | 'media' | 'baixa';

export type StackOption =
  | 'nodejs_express'
  | 'nginx'
  | 'apache'
  | 'firewall_ufw'
  | 'frontend_csp'
  | 'android_mobile'
  | 'android_adb_termux';

export interface DeviceLiveTelemetry {
  pairCode: string;
  detectedIp: string;
  ipIsPublic: boolean;
  isAndroidBrowser: boolean;
  userAgent: string;
  connectionType?: string;
  isSecureContext?: boolean;
  lastHeartbeatAt: string;
  ipChangedAlert?: boolean;
  previousIp?: string;
}

export interface PortScanResult {
  port: number;
  service: string;
  protocol: 'TCP' | 'HTTPS' | 'HTTP';
  status: 'open' | 'closed';
  riskLevel: SeverityLevel;
}

export interface HeaderCheckResult {
  name: string;
  present: boolean;
  value?: string;
  purpose: string;
  severityIfMissing: SeverityLevel;
}

export interface TlsInfo {
  enabled: boolean;
  protocol?: string;
  issuer?: string;
  subject?: string;
  validTo?: string;
  daysRemaining?: number;
  authorized?: boolean;
  error?: string;
}

export interface GeoLocationInfo {
  ip: string;
  country: string;
  countryCode: string;
  region: string;
  city: string;
  lat: number;
  lon: number;
  isp: string;
  org: string;
  asn: string;
}

export interface OpenPortExplanation {
  port: number;
  service: string;
  whyOpen: string;
  hackerMethod: string;
  howToProtect: string;
  riskLevel: SeverityLevel;
}

export interface AttackVector {
  id: string;
  attackType: string;
  originCountry: string;
  originCode: string;
  originLat: number;
  originLon: number;
  targetPort: number;
  protocol: 'HTTPS' | 'TCP' | 'HTTP' | 'TLS';
  severity: SeverityLevel;
  packetsPerSec: number;
  status: 'bloqueado' | 'em_observacao' | 'alerta_ativo';
  explanation: string;
  mitigation: string;
}

export interface VulnerabilityFinding {
  id: string;
  title: string;
  severity: SeverityLevel;
  category: string;
  description: string;
  recommendation: string;
}

export interface SecurityScript {
  id: string;
  title: string;
  filename: string;
  language: string;
  stack: string;
  description: string;
  code: string;
}

export interface NetworkTelemetry {
  normalizedUrl: string;
  hostname: string;
  reachable: boolean;
  httpStatus?: number;
  responseTimeMs?: number;
  protocolUsed: 'HTTPS' | 'HTTP' | 'MOBILE';
  ipAddresses: string[];
  geo: GeoLocationInfo;
  tls: TlsInfo;
  ports: PortScanResult[];
  headers: HeaderCheckResult[];
  serverBanner?: string;
  poweredByBanner?: string;
  scannedAt: string;
}

export interface SecurityAnalysis {
  riskScoreLabel: 'Seguro' | 'Atenção' | 'Exposto' | 'Crítico';
  summary: string;
  openPortExplanations: OpenPortExplanation[];
  attackVectors: AttackVector[];
  vulnerabilities: VulnerabilityFinding[];
  securityScripts: SecurityScript[];
}

export interface MonitoredTarget {
  id: string;
  name: string;
  url: string;
  type: TargetType;
  stack: StackOption;
  deviceModel?: string;
  deviceOs?: string;
  autoMonitor: boolean;
  createdAt: string;
  lastScanAt?: string;
  telemetry?: NetworkTelemetry;
  analysis?: SecurityAnalysis;
  analysisError?: string;
}

export interface WhatsAppAlertLog {
  id: string;
  targetId: string;
  targetName: string;
  phone: string;
  severity: SeverityLevel;
  message: string;
  timestamp: string;
  waLink: string;
  status: 'registrado' | 'pronto_para_envio';
}

export const DEVICE_OS_GROUPS: Array<{ platform: string; versions: string[] }> = [
  {
    platform: 'Android',
    versions: [
      'Android 16',
      'Android 15',
      'Android 14',
      'Android 13',
      'Android 12',
      'Android 11',
      'Android 10 ou anterior',
    ],
  },
  {
    platform: 'iPhone (iOS)',
    versions: [
      'iPhone (iOS 19 / 18)',
      'iPhone (iOS 17)',
      'iPhone (iOS 16)',
      'iPhone (iOS 15 ou anterior)',
    ],
  },
  {
    platform: 'Mac (macOS)',
    versions: [
      'Mac (macOS 15 Sequoia)',
      'Mac (macOS 14 Sonoma)',
      'Mac (macOS 13 Ventura)',
      'Mac (macOS 12 Monterey ou anterior)',
    ],
  },
];

