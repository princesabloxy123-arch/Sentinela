import { useState } from 'react';
import {
  Bell,
  Check,
  Copy,
  ExternalLink,
  Globe,
  Link2,
  MessageSquare,
  Phone,
  Plus,
  RefreshCw,
  ShieldCheck,
  Smartphone,
  Terminal,
} from 'lucide-react';
import { DEVICE_OS_GROUPS, type MonitoredTarget, type StackOption, type TargetType, type WhatsAppAlertLog } from '../types/security';

interface WhatsAppMobilePanelProps {
  whatsappPhone: string;
  onSavePhone: (phone: string) => void;
  autoAlertEnabled: boolean;
  onToggleAutoAlert: (enabled: boolean) => void;
  alertLogs: WhatsAppAlertLog[];
  activeTarget?: MonitoredTarget;
  onSendWhatsAppAlert: () => Promise<void>;
  isSendingAlert: boolean;
  alertError?: string;
  onRegisterMobileDevice: (device: { name: string; model: string; os: string; apiUrl: string }) => Promise<void>;
  onRegisterSiteLink: (site: { name: string; url: string; type: TargetType; stack: StackOption }) => Promise<void>;
  isScanningMobile: boolean;
  onConnectCurrentDevice: () => Promise<void>;
  pairCode: string;
  onCheckPairedDevice: (code: string) => Promise<void>;
  pairedStatusMessage?: string;
  onGenerateAndroidScripts: (stack: StackOption) => void;
}

export function WhatsAppMobilePanel({
  whatsappPhone,
  onSavePhone,
  autoAlertEnabled,
  onToggleAutoAlert,
  alertLogs,
  activeTarget,
  onSendWhatsAppAlert,
  isSendingAlert,
  alertError,
  onRegisterMobileDevice,
  onRegisterSiteLink,
  isScanningMobile,
  onConnectCurrentDevice,
  pairCode,
  onCheckPairedDevice,
  pairedStatusMessage,
  onGenerateAndroidScripts,
}: WhatsAppMobilePanelProps) {
  const [phoneDraft, setPhoneDraft] = useState(whatsappPhone);
  const [savedNotice, setSavedNotice] = useState(false);
  const [copiedPairLink, setCopiedPairLink] = useState(false);

  const [siteName, setSiteName] = useState('');
  const [siteUrl, setSiteUrl] = useState('');
  const [siteType, setSiteType] = useState<TargetType>('website');
  const [siteStack, setSiteStack] = useState<StackOption>('nodejs_express');

  const [deviceName, setDeviceName] = useState('');
  const [deviceModel, setDeviceModel] = useState('Galaxy S24 / iPhone 16 / MacBook');
  const [deviceOs, setDeviceOs] = useState('Android 15');
  const [deviceApiUrl, setDeviceApiUrl] = useState('');

  const pairLink =
    typeof window !== 'undefined'
      ? `${window.location.origin}/?pair=${encodeURIComponent(pairCode)}`
      : `/?pair=${pairCode}`;

  const cleanZapDigits = whatsappPhone.replace(/\D/g, '');
  const pairWhatsAppHref =
    cleanZapDigits.length >= 10
      ? `https://wa.me/${cleanZapDigits}?text=${encodeURIComponent(
          `Abra este link no seu celular Android para parear e monitorar sua rede na SentinelaWeb:\n${pairLink}`,
        )}`
      : null;

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    onSavePhone(phoneDraft.trim());
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 2500);
  };

  const handleAddDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!deviceName.trim()) return;
    await onRegisterMobileDevice({
      name: deviceName.trim(),
      model: deviceModel.trim(),
      os: deviceOs.trim(),
      apiUrl: deviceApiUrl.trim(),
    });
    setDeviceName('');
    setDeviceApiUrl('');
  };

  const handleAddSite = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!siteUrl.trim()) return;
    await onRegisterSiteLink({
      name: siteName.trim() || siteUrl.trim(),
      url: siteUrl.trim(),
      type: siteType,
      stack: siteStack,
    });
    setSiteName('');
    setSiteUrl('');
  };

  const handleCopyPairLink = async () => {
    try {
      await navigator.clipboard.writeText(pairLink);
      setCopiedPairLink(true);
      setTimeout(() => setCopiedPairLink(false), 2000);
    } catch {
      // Clipboard blocked fallback ignored
    }
  };

  return (
    <div className="grid grid-cols-1 gap-8 lg:grid-cols-12">
      {/* Left: WhatsApp Monitoring & Number Protection */}
      <div className="space-y-6 lg:col-span-6">
        <div className="border-b border-slate-800 pb-4">
          <h3 className="font-display text-lg font-semibold text-slate-100">
            Monitoramento do Número & Alertas no WhatsApp
          </h3>
          <p className="mt-1 text-sm text-slate-400">
            Cadastre seu número com DDI e DDD para receber alertas formatados caso alguma porta abra, seu IP mude de forma suspeita ou haja risco de invasão.
          </p>
        </div>

        <form onSubmit={handleSave} className="space-y-4">
          <div>
            <label htmlFor="zap-number" className="block text-xs font-medium text-slate-300">
              Seu Número de Celular / WhatsApp (DDI + DDD + Número)
            </label>
            <div className="mt-1.5 flex gap-2">
              <div className="relative flex-1">
                <Phone className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-500" />
                <input
                  id="zap-number"
                  type="tel"
                  value={phoneDraft}
                  onChange={(e) => setPhoneDraft(e.target.value)}
                  placeholder="Ex: 5511999998888"
                  className="w-full rounded-lg border border-slate-700 bg-[#0B0F17] py-2 pr-3 pl-9 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
                />
              </div>
              <button
                type="submit"
                className="shrink-0 rounded-lg bg-sky-600 px-4 py-2 text-sm font-medium text-white transition-colors hover:bg-sky-500 whitespace-nowrap"
              >
                {savedNotice ? 'Salvo' : 'Salvar Número'}
              </button>
            </div>
            <p className="mt-1.5 text-xs text-slate-500">
              Para o Brasil: digite 55 + DDD + 9 dígitos (ex: 5511987654321).
            </p>
          </div>

          <div className="flex items-center justify-between rounded-lg border border-slate-800 bg-[#0B0F17] px-4 py-3">
            <div>
              <p className="text-sm font-medium text-slate-200">
                Gerar alerta automático em vulnerabilidades críticas
              </p>
              <p className="text-xs text-slate-400">
                Registra o alerta no histórico sempre que detectar porta crítica aberta ou mudança inesperada de IP.
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={autoAlertEnabled}
              onClick={() => onToggleAutoAlert(!autoAlertEnabled)}
              className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors ${
                autoAlertEnabled ? 'bg-sky-600' : 'bg-slate-700'
              }`}
            >
              <span
                className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                  autoAlertEnabled ? 'translate-x-6' : 'translate-x-1'
                }`}
              />
            </button>
          </div>
        </form>

        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#0B0F17] p-4">
          <div>
            <p className="text-sm font-medium text-slate-200">
              Enviar resumo de segurança do alvo atual
            </p>
            <p className="text-xs text-slate-400">
              {activeTarget
                ? `Alvo selecionado: ${activeTarget.name}`
                : 'Conecte seu celular ou escaneie um site primeiro.'}
            </p>
          </div>
          <button
            type="button"
            disabled={!activeTarget || !whatsappPhone || isSendingAlert}
            onClick={onSendWhatsAppAlert}
            className="inline-flex items-center gap-2 rounded-lg border border-emerald-600/50 bg-emerald-600/15 px-4 py-2 text-xs font-medium text-emerald-300 transition-colors hover:bg-emerald-600/25 disabled:cursor-not-allowed disabled:opacity-50 whitespace-nowrap"
          >
            <MessageSquare className="h-4 w-4" />
            <span>{isSendingAlert ? 'Preparando...' : 'Preparar Alerta WhatsApp'}</span>
          </button>
        </div>

        {alertError && (
          <div className="rounded-lg border border-red-500/40 bg-red-950/30 px-4 py-2.5 text-xs text-red-200">
            {alertError}
          </div>
        )}

        {/* Alert Log */}
        <div>
          <h4 className="flex items-center gap-2 text-xs font-semibold tracking-wide text-slate-300">
            <Bell className="h-3.5 w-3.5 text-sky-400" />
            <span>Histórico de Alertas WhatsApp ({alertLogs.length})</span>
          </h4>
          {alertLogs.length === 0 ? (
            <p className="mt-3 rounded-lg border border-slate-800 bg-[#0B0F17] p-4 text-xs text-slate-400">
              Nenhum alerta gerado ainda. Salve seu número e conecte seu celular ou site para registrar notificações.
            </p>
          ) : (
            <div className="mt-3 divide-y divide-slate-800 rounded-lg border border-slate-800 bg-[#0B0F17]">
              {alertLogs.map((log) => (
                <div key={log.id} className="p-3.5">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-slate-200">{log.targetName}</span>
                    <span className="font-mono text-slate-400">
                      {new Date(log.timestamp).toLocaleTimeString('pt-BR')} · +{log.phone}
                    </span>
                  </div>
                  <pre className="mt-2 whitespace-pre-wrap font-mono text-[11px] leading-relaxed text-slate-300">
                    {log.message}
                  </pre>
                  <div className="mt-2.5 flex justify-end">
                    <a
                      href={log.waLink}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 hover:text-emerald-300"
                    >
                      <span>Abrir no WhatsApp</span>
                      <ExternalLink className="h-3.5 w-3.5" />
                    </a>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Right: Direct Android Device Connection, Pairing & Protection Scripts */}
      <div className="space-y-6 lg:col-span-6">
        <div className="border-b border-slate-800 pb-4">
          <h3 className="font-display text-lg font-semibold text-slate-100">
            Conectar Seu Aparelho Android Direto na Plataforma
          </h3>
          <p className="mt-1 text-sm text-slate-400">
            Pareie seu celular Android para analisar o IP público, verificar se a porta de depuração ADB (5555) ou SSH está exposta e monitorar mudanças de rede em tempo real.
          </p>
        </div>

        {/* Tool 1: Live Pair Link & 1-Click Connect */}
        <div className="space-y-4 rounded-xl border border-slate-800 bg-[#0B0F17] p-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <Smartphone className="h-4 w-4 text-sky-400" />
              <span>Pareamento Ao Vivo do Celular Android</span>
            </div>
            <span className="font-mono text-xs text-sky-400">{pairCode}</span>
          </div>

          <p className="text-xs leading-relaxed text-slate-400">
            <strong className="text-slate-200">Se você já está no celular Android:</strong> clique no botão azul abaixo.{' '}
            <strong className="text-slate-200">Se está no computador:</strong> envie ou abra este link no navegador do seu celular Android:
          </p>

          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-800 bg-[#111827] px-3 py-2">
            <Link2 className="h-3.5 w-3.5 shrink-0 text-slate-500" />
            <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-slate-300">
              {pairLink}
            </span>
            <button
              type="button"
              onClick={handleCopyPairLink}
              className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-800"
            >
              {copiedPairLink ? (
                <>
                  <Check className="h-3 w-3 text-emerald-400" />
                  <span>Copiado</span>
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" />
                  <span>Copiar Link</span>
                </>
              )}
            </button>
          </div>

          <div className="flex flex-wrap gap-2.5">
            <button
              type="button"
              disabled={isScanningMobile}
              onClick={onConnectCurrentDevice}
              className="inline-flex flex-1 items-center justify-center gap-2 rounded-lg bg-sky-600 px-4 py-2.5 text-xs font-medium text-white transition-colors hover:bg-sky-500 disabled:opacity-50 whitespace-nowrap"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isScanningMobile ? 'animate-spin' : ''}`} />
              <span>{isScanningMobile ? 'Analisando Aparelho...' : 'Conectar e Analisar Este Aparelho'}</span>
            </button>

            <button
              type="button"
              disabled={isScanningMobile}
              onClick={() => onCheckPairedDevice(pairCode)}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2.5 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
            >
              <span>Buscar Celular Pareado</span>
            </button>

            {pairWhatsAppHref && (
              <a
                href={pairWhatsAppHref}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-emerald-600/50 bg-emerald-600/15 px-3.5 py-2.5 text-xs font-medium text-emerald-300 hover:bg-emerald-600/25 whitespace-nowrap"
              >
                <MessageSquare className="h-3.5 w-3.5" />
                <span>Enviar Link no Meu Zap</span>
              </a>
            )}
          </div>

          {pairedStatusMessage && (
            <p className="rounded-lg border border-slate-800 bg-[#111827] px-3 py-2 text-xs text-slate-300">
              {pairedStatusMessage}
            </p>
          )}
        </div>

        {/* Tool 2: Honest Technical Explanation on Android Scripts */}
        <div className="space-y-3 rounded-xl border border-slate-800 bg-[#0B0F17] p-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
            <span>Tem como colocar script para proteger o Android?</span>
          </div>

          <div className="space-y-2.5 text-xs leading-relaxed text-slate-300">
            <p>
              <strong className="text-slate-100">1. Direto pelo navegador (sem root):</strong> Por proteção do próprio Google Android, nenhum site consegue instalar scripts no sistema do aparelho sozinho. Por isso, o monitoramento ao vivo aqui analisa seu <strong className="text-slate-100">IP público, rede Wi-Fi/4G/5G e portas expostas (como ADB 5555)</strong> enquanto a sessão estiver pareada.
            </p>
            <p>
              <strong className="text-slate-100">2. Scripts direto no seu aparelho (ADB / Termux):</strong> Você pode gerar comandos de verificação e bloqueio (fechar depuração Wi-Fi 5555, auditar apps com permissões perigosas e configurar DNS seguro anti-malware) e colar no <strong className="text-slate-100">Termux</strong> ou via <strong className="text-slate-100">ADB no PC</strong>.
            </p>
            <p>
              <strong className="text-slate-100">3. Scripts no código de um App Android seu:</strong> Se você desenvolve ou tem o código do seu aplicativo, insira o <code className="font-mono text-sky-400">network_security_config.xml</code> para bloquear conexões HTTP inseguras e evitar interceptação de dados.
            </p>
          </div>

          <div className="flex flex-wrap gap-2 pt-2">
            <button
              type="button"
              onClick={() => onGenerateAndroidScripts('android_adb_termux')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-xs font-medium text-sky-300 hover:bg-sky-500/20"
            >
              <Terminal className="h-3.5 w-3.5" />
              <span>Gerar Scripts ADB / Termux (Aparelho)</span>
            </button>
            <button
              type="button"
              onClick={() => onGenerateAndroidScripts('android_mobile')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              <span>Gerar Scripts App Android (XML)</span>
            </button>
          </div>
        </div>

        {/* Tool 3: Manual Device + API Registration */}
        <form onSubmit={handleAddDevice} className="space-y-3 rounded-xl border border-slate-800 bg-[#0B0F17] p-5">
          <p className="text-sm font-semibold text-slate-200">
            Cadastrar Device (Android, iPhone ou Mac) Manualmente
          </p>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="dev-name" className="block text-xs text-slate-400">
                Nome do Device
              </label>
              <input
                id="dev-name"
                type="text"
                required
                value={deviceName}
                onChange={(e) => setDeviceName(e.target.value)}
                placeholder="Ex: Meu Android, iPhone ou Mac"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111827] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="dev-os" className="block text-xs text-slate-400">
                Sistema e Versão (Android, iPhone ou Mac)
              </label>
              <select
                id="dev-os"
                value={deviceOs}
                onChange={(e) => setDeviceOs(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111827] px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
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
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="dev-model" className="block text-xs text-slate-400">
                Modelo do Aparelho
              </label>
              <input
                id="dev-model"
                type="text"
                value={deviceModel}
                onChange={(e) => setDeviceModel(e.target.value)}
                placeholder="Ex: Galaxy S24, iPhone 16 Pro, MacBook M3"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111827] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="dev-api" className="block text-xs text-slate-400">
                API / Site que o App acessa (opcional)
              </label>
              <input
                id="dev-api"
                type="text"
                value={deviceApiUrl}
                onChange={(e) => setDeviceApiUrl(e.target.value)}
                placeholder="Ex: https://api.meuapp.com"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111827] px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={isScanningMobile || !deviceName.trim()}
            className="inline-flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-medium text-slate-100 transition-colors hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>Monitorar Celular Agora (Abre Varredura no Globo)</span>
          </button>
        </form>

        {/* Tool 4: Configure Site / Link to Monitor */}
        <form onSubmit={handleAddSite} className="space-y-3 rounded-xl border border-slate-800 bg-[#0B0F17] p-5">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
            <Globe className="h-4 w-4 text-sky-400" />
            <span>Configurar Site ou App/API para Monitorar</span>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="cfg-site-name" className="block text-xs text-slate-400">
                Nome do Projeto (opcional)
              </label>
              <input
                id="cfg-site-name"
                type="text"
                value={siteName}
                onChange={(e) => setSiteName(e.target.value)}
                placeholder="Ex: Minha Loja Virtual"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111827] px-3 py-2 text-sm text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="cfg-site-type" className="block text-xs text-slate-400">
                Tipo de Alvo
              </label>
              <select
                id="cfg-site-type"
                value={siteType}
                onChange={(e) => setSiteType(e.target.value as TargetType)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111827] px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                <option value="website">Site Web</option>
                <option value="app_api">App / API</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="cfg-site-url" className="block text-xs text-slate-400">
                Link / Domínio (HTTP ou HTTPS)
              </label>
              <input
                id="cfg-site-url"
                type="text"
                required
                value={siteUrl}
                onChange={(e) => setSiteUrl(e.target.value)}
                placeholder="https://seusite.com.br"
                className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111827] px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="cfg-site-stack" className="block text-xs text-slate-400">
                Tecnologia (para scripts)
              </label>
              <select
                id="cfg-site-stack"
                value={siteStack}
                onChange={(e) => setSiteStack(e.target.value as StackOption)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-[#111827] px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
              >
                <option value="nodejs_express">Node.js / Express</option>
                <option value="nginx">Nginx</option>
                <option value="apache">Apache (.htaccess)</option>
                <option value="firewall_ufw">Firewall UFW</option>
                <option value="frontend_csp">Frontend CSP</option>
              </select>
            </div>
          </div>

          <button
            type="submit"
            disabled={isScanningMobile || !siteUrl.trim()}
            className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-sky-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isScanningMobile ? 'animate-spin' : ''}`} />
            <span>Salvar Link & Abrir Varredura Flutuante</span>
          </button>
        </form>
      </div>
    </div>
  );
}
