import { useState } from 'react';
import { Check, Copy, FileCode2, Flame, GitBranch, Terminal } from 'lucide-react';
import firebaseConfig from '../../firebase-applet-config.json';
import { FIREBASE_DATABASE_ID, FIREBASE_PROJECT_ID } from '../lib/firebase';

const SNIPPETS: Array<{ id: string; title: string; filename: string; desc: string; content: string }> = [
  {
    id: 'config',
    title: '1. Chaves e API do Firebase (firebase-applet-config.json)',
    filename: 'firebase-applet-config.json',
    desc: 'Arquivo já preenchido com seu projeto Firebase. Se você criar outro projeto ou trocar a API no console, basta editar estes campos aqui ou definir VITE_FIREBASE_* no build.',
    content: JSON.stringify(firebaseConfig, null, 2),
  },
  {
    id: 'firebase_json',
    title: '2. Configuração de Hospedagem e Cabeçalhos (firebase.json)',
    filename: 'firebase.json',
    desc: 'Aponta a pasta dist/ gerada pelo Vite para o Firebase Hosting com cabeçalhos HSTS, X-Frame-Options, nosniff e regras do Firestore.',
    content: `{
  "firestore": {
    "rules": "firestore.rules",
    "indexes": "firestore.indexes.json"
  },
  "hosting": {
    "public": "dist",
    "ignore": ["firebase.json", "**/.*", "**/node_modules/**"],
    "rewrites": [{ "source": "**", "destination": "/index.html" }],
    "headers": [
      {
        "source": "**",
        "headers": [
          { "key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains" },
          { "key": "X-Content-Type-Options", "value": "nosniff" },
          { "key": "X-Frame-Options", "value": "SAMEORIGIN" }
        ]
      }
    ]
  }
}`,
  },
  {
    id: 'firebaserc',
    title: '3. Projeto Padrão (.firebaserc)',
    filename: '.firebaserc',
    desc: 'Vincula o comando firebase deploy diretamente ao seu projeto no Firebase.',
    content: `{
  "projects": {
    "default": "${FIREBASE_PROJECT_ID}"
  }
}`,
  },
  {
    id: 'gh_action',
    title: '4. Automação GitHub -> Firebase (.github/workflows/firebase-hosting.yml)',
    filename: '.github/workflows/firebase-hosting.yml',
    desc: 'Ao dar git push na branch main no GitHub, este workflow gera o build e publica no Firebase Hosting automaticamente.',
    content: `name: Deploy SentinelaWeb to Firebase Hosting
on:
  push:
    branches: [main, master]
  workflow_dispatch:
jobs:
  build_and_deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
      - run: npm install --legacy-peer-deps
      - run: npm run build
      - uses: FirebaseExtended/action-hosting-deploy@v0
        with:
          repoToken: \${{ secrets.GITHUB_TOKEN }}
          firebaseServiceAccount: \${{ secrets.FIREBASE_SERVICE_ACCOUNT_${FIREBASE_PROJECT_ID.toUpperCase().replace(/[^A-Z0-9]+/g, '_')} }}
          channelId: live
          projectId: ${FIREBASE_PROJECT_ID}`,
  },
  {
    id: 'git_cmds',
    title: '5. Comandos Exatos para Subir no GitHub e Publicar no Firebase',
    filename: 'comandos-github-firebase.sh',
    desc: 'Execute estes comandos na pasta do projeto para enviar tudo ao seu GitHub e publicar no Firebase.',
    content: `# 1) Subir código para o seu GitHub
git init
git add .
git commit -m "SentinelaWeb pronto para Firebase"
git branch -M main
git remote add origin https://github.com/SEU_USUARIO/sentinela-web.git
git push -u origin main

# 2) Publicar manual no Firebase Hosting + Firestore
npm install -g firebase-tools
firebase login
npm install --legacy-peer-deps
npm run build
firebase deploy --only hosting,firestore`,
  },
  {
    id: 'dns_adsense',
    title: '6. DNS Padrão para Domínio Próprio & Google AdSense',
    filename: 'dns-padrao-adsense.txt',
    desc: 'O Google AdSense exige domínio próprio (ex.: seusite.com.br) — subdomínios .web.app ou .run.app costumam ser recusados. Mantenha os Nameservers do seu registrador (Registro.br / Cloudflare / Hostinger) e configure estes registros na Zona DNS:',
    content: `# 1) REGISTROS DNS PADRÃO (Firebase Hosting -> seu domínio próprio)
# Firebase Console -> Hosting -> Adicionar domínio personalizado:
#
# Tipo   | Nome/Host | Valor / Destino
# -------|-----------|-----------------------------------------------------
# TXT    | @         | (código hosting-site=... gerado pelo Firebase)
# A      | @         | 199.36.158.100  (confirme o IP exibido no Firebase)
# CNAME  | www       | ${FIREBASE_PROJECT_ID}.web.app
#
# Obs. Cloudflare: mantenha o Proxy DESLIGADO (nuvem cinza / DNS Only)
# até o certificado HTTPS do Firebase ser emitido.

# 2) ARQUIVO public/ads.txt (já ativo no projeto)
google.com, pub-3548110360380961, DIRECT, f08c47fec0942fa0

# 3) TAG ADSENSE NO <head> DO index.html (já ativa)
<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-3548110360380961" crossorigin="anonymous"></script>`,
  },
];

export function FirebaseDeployPanel() {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId(null), 2000);
    } catch {
      // Clipboard ignored
    }
  };

  return (
    <div className="space-y-5">
      <div className="rounded-xl border border-slate-800 bg-[#0B0F17] p-5 space-y-3">
        <div className="flex items-center gap-2">
          <Flame className="h-5 w-5 text-amber-400" />
          <h4 className="font-display text-base font-semibold text-slate-100">
            Preparação Completa para Firebase Hosting, Firestore & GitHub
          </h4>
        </div>
        <p className="text-xs leading-relaxed text-slate-300">
          Todos os arquivos de configuração (<code className="text-sky-300">firebase.json</code>,{' '}
          <code className="text-sky-300">.firebaserc</code>,{' '}
          <code className="text-sky-300">firebase-applet-config.json</code>,{' '}
          <code className="text-sky-300">firestore.rules</code> e{' '}
          <code className="text-sky-300">.github/workflows/firebase-hosting.yml</code>) já foram criados no repositório pronto para você subir no GitHub e hospedar no Firebase.
        </p>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-xs">
          <div className="rounded-lg border border-slate-800 bg-[#111827] p-3">
            <p className="text-slate-400">Projeto Firebase Provisionado</p>
            <p className="mt-1 font-mono font-semibold text-sky-300">{FIREBASE_PROJECT_ID}</p>
          </div>
          <div className="rounded-lg border border-slate-800 bg-[#111827] p-3">
            <p className="text-slate-400">Banco Firestore Provisionado</p>
            <p className="mt-1 truncate font-mono font-semibold text-emerald-300">{FIREBASE_DATABASE_ID}</p>
          </div>
        </div>

        <div className="rounded-lg border border-amber-500/35 bg-amber-950/20 p-3 text-xs leading-relaxed text-amber-100">
          <strong>Importante sobre APIs e Senha Admin:</strong> nunca coloque <code className="font-mono">GEMINI_API_KEY</code> ou <code className="font-mono">ADMIN_ACCESS_PASSCODE</code> no código público do GitHub. Configure essas duas variáveis somente em <strong>Settings &gt; Secrets</strong> do servidor Node (Cloud Run / Firebase App Hosting / VPS).
        </div>
      </div>

      <div className="space-y-4">
        {SNIPPETS.map((item) => (
          <div
            key={item.id}
            className="rounded-xl border border-slate-800 bg-[#0B0F17] p-4 space-y-2.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {item.id === 'git_cmds' ? (
                  <Terminal className="h-4 w-4 text-emerald-400" />
                ) : item.id === 'gh_action' ? (
                  <GitBranch className="h-4 w-4 text-sky-400" />
                ) : (
                  <FileCode2 className="h-4 w-4 text-sky-400" />
                )}
                <h5 className="font-display text-sm font-semibold text-slate-100">{item.title}</h5>
              </div>

              <button
                type="button"
                onClick={() => void handleCopy(item.id, item.content)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-[#111827] px-3 py-1 text-[11px] font-medium text-slate-200 hover:border-sky-500/60"
              >
                {copiedId === item.id ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                    <span>Copiado</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    <span>Copiar {item.filename}</span>
                  </>
                )}
              </button>
            </div>

            <p className="text-xs text-slate-400">{item.desc}</p>

            <pre className="max-h-[240px] overflow-y-auto whitespace-pre-wrap rounded-lg border border-slate-800 bg-[#05070C] p-3.5 font-mono text-[11px] leading-relaxed text-emerald-200">
              {item.content}
            </pre>
          </div>
        ))}
      </div>
    </div>
  );
}
