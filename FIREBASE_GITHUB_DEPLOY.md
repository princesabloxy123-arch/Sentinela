# SentinelaWeb — Guia Completo de GitHub + Firebase Hosting

## 1. Onde Colocar as Chaves / API do Firebase
O arquivo `firebase-applet-config.json` na raiz já está configurado com o seu projeto provisionado (`dazzling-decorator-x01dl`):
- `apiKey`
- `authDomain`
- `projectId`
- `firestoreDatabaseId`
- `appId`

Se você quiser apontar para outro projeto Firebase depois, basta substituir os campos em `firebase-applet-config.json` (ou configurar variáveis `VITE_FIREBASE_API_KEY`, `VITE_FIREBASE_PROJECT_ID`, `VITE_FIREBASE_AUTH_DOMAIN`, `VITE_FIREBASE_APP_ID`, `VITE_FIREBASE_DB_ID` no ambiente de build).

## 2. Subir Todo o Código para o GitHub
```bash
git init
git add .
git commit -m "SentinelaWeb pronto para Firebase Hosting e Firestore"
git branch -M main
git remote add origin https://github.com/SEU_USUARIO/sentinela-web.git
git push -u origin main
```

## 3. Publicar Manualmente pelo Terminal (Firebase CLI)
```bash
npm install -g firebase-tools
firebase login
npm install --legacy-peer-deps
npm run build
firebase deploy --only hosting,firestore
```

## 4. Publicação Automática no GitHub Actions
O arquivo `.github/workflows/firebase-hosting.yml` já está pronto no projeto (sem `cache: 'npm'`, pois o repositório não usa `package-lock.json`, e com botão manual `workflow_dispatch`).
1. No **Firebase Console**, abra **Build -> Hosting -> Começar** pelo menos uma vez para ativar o site padrão do projeto.
2. No GitHub, abra **Settings -> Secrets and variables -> Actions**.
3. Crie o segredo com a chave JSON da Conta de Serviço (ex.: `FIREBASE_SERVICE_ACCOUNT_SENTINELA_E6A41` no seu projeto).
4. Todo `git push` em `main`/`master` (ou clique em **Actions -> Run workflow**) fará `npm run build` e publicará automaticamente em Firebase Hosting.

## 5. Observação sobre Backend Node.js (`/api/*`)
- O **Firebase Hosting** publica o frontend estático (`dist/`), o **Firestore** e o **Firebase Auth**.
- As rotas de varredura de rede TCP/DNS, Gemini AI e Terminal Net (`server.ts`) precisam do servidor Node.js ativo (ex.: **Google Cloud Run**, **Firebase App Hosting** ou VPS com `npm run build && npm start` e as variáveis `GEMINI_API_KEY` + `ADMIN_ACCESS_PASSCODE` configuradas no servidor).

## 6. DNS Padrão para Domínio Próprio & Google AdSense
O Google AdSense normalmente **não aprova** subdomínios gratuitos como `*.web.app`, `*.firebaseapp.com` ou `*.run.app`. Para usar AdSense, vincule um **domínio próprio** (ex.: `seudominio.com.br`) no **Firebase Console -> Hosting -> Adicionar domínio personalizado**:

1. **Nameservers (DNS do Registrador):** o Firebase Hosting **não usa** Nameservers (`ns1/ns2`) próprios. Mantenha os Nameservers padrão do seu registrador (Registro.br, Cloudflare, Hostinger, GoDaddy) e adicione os registros abaixo na Zona DNS:
   - **Registro `TXT` (Verificação):** Host `@` -> Valor `hosting-site=...` exibido no Console do Firebase.
   - **Registro `A` (Domínio raiz `@`):** Host `@` -> Valor IPv4 padrão do Firebase Hosting (`199.36.158.100`, ou os 2 IPs exibidos no assistente do Firebase para o projeto `dazzling-decorator-x01dl`).
   - **Registro `CNAME` (`www`):** Host `www` -> Aponta para `dazzling-decorator-x01dl.web.app`.
   - *(Se usar Cloudflare, deixe a nuvem em **DNS Only / cinza** até o SSL do Firebase ficar ativo.)*
2. **Ativar Google AdSense no projeto:**
   - Edite `public/ads.txt` descomentando a linha e colocando seu Publisher ID real (`google.com, pub-XXXXXXXXXXXXXXXX, DIRECT, f08c47fec0942fa0`).
   - Defina a variável `VITE_ADSENSE_CLIENT="ca-pub-XXXXXXXXXXXXXXXX"` antes de rodar `npm run build` (ou cole a meta/script do AdSense no `index.html`).

