export interface ProtocolLayer {
  layer: string;
  protocols: string;
  role: string;
  example: string;
}

export interface PortGuideItem {
  port: string;
  protocol: 'TCP' | 'UDP' | 'TCP/UDP';
  service: string;
  howItWorks: string;
  attackRisk: string;
  howToDefend: string;
}

export interface HostingProgramItem {
  name: string;
  category: string;
  whereCodeLives: string;
  purpose: string;
}

export interface AuditToolItem {
  name: string;
  side: 'Defesa (Blue Team)' | 'Auditoria (Pentest Ético)';
  platform: string;
  howItOperates: string;
}

export const TCP_IP_LAYERS: ProtocolLayer[] = [
  {
    layer: '4. Aplicação',
    protocols: 'HTTP, HTTPS, DNS, SSH, FTP, SMTP',
    role: 'É onde o usuário e o código conversam: navegadores, APIs, e-mails e terminais enviam pedidos e recebem respostas.',
    example: 'Seu navegador pede GET /index.html via HTTPS na porta 443.',
  },
  {
    layer: '3. Transporte',
    protocols: 'TCP (confiável) e UDP (rápido)',
    role: 'Divide os dados em pacotes, numera na ordem certa e entrega na PORTA específica do programa dentro do servidor.',
    example: 'TCP faz o aperto de mão (SYN -> SYN-ACK -> ACK) antes de enviar dados.',
  },
  {
    layer: '2. Internet (Rede)',
    protocols: 'IP (IPv4 / IPv6), ICMP',
    role: 'Coloca o endereço IP de origem e o endereço IP de destino em cada pacote para que os roteadores saibam para qual país/servidor enviar.',
    example: 'IP de origem 177.x.x.x -> IP de destino 142.250.x.x.',
  },
  {
    layer: '1. Acesso à Rede',
    protocols: 'Wi-Fi (802.11), Ethernet, Fibra Óptica, 4G/5G',
    role: 'Transforma os pacotes em sinais elétricos, luz ou ondas de rádio pelos cabos, antenas e roteadores.',
    example: 'Seu celular transmite pelo Wi-Fi ou torre 5G até o provedor.',
  },
];

export const ALL_PORTS_GUIDE: PortGuideItem[] = [
  {
    port: '20 / 21',
    protocol: 'TCP',
    service: 'FTP (Transferência de Arquivos)',
    howItWorks: 'Usada antigamente para subir arquivos de um site para a hospedagem. Envia usuário e senha sem criptografia.',
    attackRisk: 'Qualquer pessoa na mesma rede Wi-Fi pode capturar a senha em texto puro ou tentar força bruta.',
    howToDefend: 'Feche a porta 21 no firewall (ufw deny 21) e use SFTP (porta 22 com criptografia).',
  },
  {
    port: '22',
    protocol: 'TCP',
    service: 'SSH / SFTP (Acesso Remoto Seguro)',
    howItWorks: 'Abre um terminal criptografado direto no servidor Linux ou Mac para gerenciar arquivos e reiniciar serviços.',
    attackRisk: 'Robôs na internet testam milhares de senhas no usuário "root" 24 horas por dia.',
    howToDefend: 'Desative login do root por senha, use apenas Chave SSH e ative o Fail2Ban.',
  },
  {
    port: '23',
    protocol: 'TCP',
    service: 'Telnet',
    howItWorks: 'Terminal remoto antigo sem criptografia. Tudo o que você digita viaja aberto na rede.',
    attackRisk: 'Interceptação imediata de senhas e comandos de administrador.',
    howToDefend: 'Desative o serviço Telnet imediatamente e bloqueie com ufw deny 23.',
  },
  {
    port: '25 / 465 / 587',
    protocol: 'TCP',
    service: 'SMTP (Envio de E-mails)',
    howItWorks: 'Roteia mensagens de e-mail entre servidores.',
    attackRisk: 'Servidores mal configurados (Open Relay) são usados por spammers para enviar phishing.',
    howToDefend: 'Exija autenticação TLS na porta 587/465 e configure SPF, DKIM e DMARC.',
  },
  {
    port: '53',
    protocol: 'TCP/UDP',
    service: 'DNS (Lista Telefônica da Internet)',
    howItWorks: 'Traduz nomes como seusite.com.br para o endereço IP numérico (ex: 104.21.10.5).',
    attackRisk: 'Ataques de DNS Spoofing ou amplificação DDoS sobrecarregam o servidor.',
    howToDefend: 'Não exponha DNS recursivo aberto e habilite DNSSEC no domínio.',
  },
  {
    port: '80',
    protocol: 'TCP',
    service: 'HTTP (Web sem Criptografia)',
    howItWorks: 'Serve páginas web em texto aberto. Hoje deve servir apenas para redirecionar para a porta 443.',
    attackRisk: 'Interceptação Man-in-the-Middle (roubo de cookies, senhas e formulários em Wi-Fi público).',
    howToDefend: 'Redirecione 100% do tráfego HTTP (80) para HTTPS (443) com cabeçalho HSTS.',
  },
  {
    port: '443',
    protocol: 'TCP',
    service: 'HTTPS (HTTP + TLS/SSL Criptografado)',
    howItWorks: 'Cria um túnel criptografado (cadeado no navegador) antes de enviar qualquer dado ou senha.',
    attackRisk: 'A porta em si é segura, mas vulnerabilidades no código do site (SQLi, XSS) ainda passam por ela.',
    howToDefend: 'Use TLS 1.2/1.3 válido, WAF (Cloudflare) e cabeçalhos CSP, HSTS e X-Frame-Options.',
  },
  {
    port: '3306 / 5432 / 27017',
    protocol: 'TCP',
    service: 'Bancos de Dados (MySQL, PostgreSQL, MongoDB)',
    howItWorks: 'Portas onde o backend grava e lê usuários, senhas, pedidos e registros do sistema.',
    attackRisk: 'Se ficar aberta para a internet (0.0.0.0), invasores tentam senhas padrão ou baixam todo o banco de clientes.',
    howToDefend: 'Vincule o banco apenas a 127.0.0.1 (localhost) e bloqueie essas portas no firewall externo.',
  },
  {
    port: '3389',
    protocol: 'TCP',
    service: 'RDP (Área de Trabalho Remota Windows)',
    howItWorks: 'Permite controlar a tela de um servidor ou PC Windows à distância.',
    attackRisk: 'Um dos alvos número 1 de Ransomware (sequestro de arquivos por força bruta).',
    howToDefend: 'Nunca exponha a porta 3389 direto na internet; exija VPN antes de conectar.',
  },
  {
    port: '5555 / 5037',
    protocol: 'TCP',
    service: 'ADB Wi-Fi (Android Debug Bridge)',
    howItWorks: 'Porta de desenvolvedor usada para instalar APKs e enviar comandos ao sistema Android.',
    attackRisk: 'Se ficar aberta em Wi-Fi público, qualquer pessoa na rede pode instalar spyware ou extrair arquivos do celular sem senha.',
    howToDefend: 'Desative "Depuração sem fio" nas Opções do Desenvolvedor e rode "adb usb" no terminal.',
  },
  {
    port: '6379',
    protocol: 'TCP',
    service: 'Redis (Cache em Memória)',
    howItWorks: 'Armazena sessões de login e filas rápidas na memória RAM.',
    attackRisk: 'Muitas instalações vêm sem senha; invasores leem tokens de sessão ou gravam chaves SSH no servidor.',
    howToDefend: 'Ative requirepass, renomeie comandos perigosos e restrinja a 127.0.0.1.',
  },
  {
    port: '8080 / 3000',
    protocol: 'TCP',
    service: 'Servidores de Aplicação (Node.js / Proxy / Dev)',
    howItWorks: 'Portas internas onde rodam APIs Node, Java ou painéis antes do Nginx/Cloudflare.',
    attackRisk: 'Expor direto pula a proteção SSL e o WAF do proxy reverso.',
    howToDefend: 'Deixe apenas o Nginx (443) acessível de fora fazendo proxy interno para 127.0.0.1:3000.',
  },
];

export const HOSTING_PROGRAMS: HostingProgramItem[] = [
  {
    name: 'Nginx e Apache HTTP Server',
    category: 'Servidores Web & Proxy Reverso',
    whereCodeLives: '/var/www/html/ ou /var/www/meusite/ (configurações em /etc/nginx/ ou /etc/apache2/)',
    purpose: 'Recebem as conexões nas portas 80/443, aplicam o certificado SSL/TLS e entregam as páginas ao navegador.',
  },
  {
    name: 'Node.js / Express / Python / PHP',
    category: 'Servidores de Aplicação (Backend)',
    whereCodeLives: '/var/www/app/server.ts ou /home/usuario/app/ (com arquivo .env de segredos fora da pasta pública)',
    purpose: 'Processam logins, regras de negócio, validações e consultam o banco de dados com segurança.',
  },
  {
    name: 'Docker & Containers',
    category: 'Isolamento de Aplicações',
    whereCodeLives: 'Dentro de containers isolados descritos por Dockerfile e docker-compose.yml',
    purpose: 'Se uma falha ocorrer em um app, o invasor fica preso dentro do container sem atingir o servidor inteiro.',
  },
  {
    name: 'Cloudflare / WAF & CDN',
    category: 'Blindagem de Borda (Proxy na Nuvem)',
    whereCodeLives: 'Na nuvem antes de chegar ao IP real do seu servidor',
    purpose: 'Esconde seu IP de hospedagem real, absorve ataques DDoS e bloqueia injeções SQL/XSS antes de tocar seu servidor.',
  },
  {
    name: 'VPS Linux (Ubuntu/Debian), cPanel e Cloud Run',
    category: 'Infraestrutura de Hospedagem',
    whereCodeLives: 'Máquinas virtuais ou serviços gerenciados com SSH e painel web',
    purpose: 'Fornecem o endereço IP público, CPU, disco e firewall para manter o site online 24 horas.',
  },
];

export const AUDIT_AND_DEFENSE_TOOLS: AuditToolItem[] = [
  {
    name: 'Nmap (Network Mapper)',
    side: 'Auditoria (Pentest Ético)',
    platform: 'Linux, macOS, Windows e Termux (Android)',
    howItOperates: 'Envia pacotes TCP/UDP para descobrir quais portas do SEU servidor ficaram abertas por descuido antes que um atacante as ache.',
  },
  {
    name: 'Wireshark e tcpdump',
    side: 'Defesa (Blue Team)',
    platform: 'Linux, macOS e Windows',
    howItOperates: 'Capturam pacotes trafegando na rede para provar se senhas estão viajando em texto aberto (HTTP) ou protegidas (HTTPS).',
  },
  {
    name: 'cURL e OpenSSL',
    side: 'Defesa (Blue Team)',
    platform: 'Linux, macOS, Windows e Android Termux',
    howItOperates: 'Testam cabeçalhos HTTP de proteção (curl -I) e validam certificados SSL/TLS (openssl s_client) diretamente pelo terminal.',
  },
  {
    name: 'UFW / iptables / Fail2Ban',
    side: 'Defesa (Blue Team)',
    platform: 'Servidores Linux (Ubuntu/Debian)',
    howItOperates: 'O UFW fecha portas desnecessárias e o Fail2Ban bloqueia automaticamente IPs que erram senha várias vezes no SSH ou login.',
  },
  {
    name: 'ADB (Android Debug Bridge) e Termux',
    side: 'Auditoria (Pentest Ético)',
    platform: 'Android + PC (Windows/Mac/Linux)',
    howItOperates: 'Permitem auditar conexões ativas no aparelho, desativar depuração Wi-Fi 5555 e verificar permissões perigosas de aplicativos.',
  },
  {
    name: 'Burp Suite / OWASP ZAP',
    side: 'Auditoria (Pentest Ético)',
    platform: 'Windows, macOS e Linux',
    howItOperates: 'Inspecionam formulários e APIs do seu próprio sistema para encontrar brechas de XSS, SQL Injection e falhas de autenticação.',
  },
];

export type CommandCategory =
  | 'Diretórios & Arquivos Linux'
  | 'Rede, Portas & Firewall'
  | 'Celular Android & Auditoria';

export interface CommandDocItem {
  command: string;
  category: CommandCategory;
  summary: string;
  howItWorks: string;
  howItActs: string;
  example: string;
  sampleCmd: string;
}

export const TERMINAL_COMMANDS_GUIDE: CommandDocItem[] = [
  {
    command: 'pwd',
    category: 'Diretórios & Arquivos Linux',
    summary: 'Print Working Directory — mostra exatamente em qual pasta você está agora.',
    howItWorks: 'Lê a variável de sessão do shell e imprime o caminho completo desde a raiz "/" até a pasta atual.',
    howItActs: 'Evita que o administrador apague ou edite arquivos na pasta errada (por exemplo, confundir pasta de teste com /var/www).',
    example: 'pwd  ->  /var/www/sentinela-web',
    sampleCmd: 'pwd',
  },
  {
    command: 'cd <pasta>',
    category: 'Diretórios & Arquivos Linux',
    summary: 'Change Directory — entra em uma pasta específica, volta um nível (cd ..) ou vai para a pasta inicial (cd ~).',
    howItWorks: 'Altera o ponteiro de diretório ativo do terminal para o caminho absoluto (/etc/nginx) ou relativo informado.',
    howItActs: 'É o comando principal para entrar na pasta onde fica hospedado o site (/var/www), nas configurações (/etc/nginx) ou nos logs (/var/log).',
    example: 'cd /var/www/sentinela-web  |  cd ..',
    sampleCmd: 'cd /var/www/sentinela-web',
  },
  {
    command: 'ls -la',
    category: 'Diretórios & Arquivos Linux',
    summary: 'Lista todos os arquivos e subpastas, incluindo arquivos ocultos começando com ponto (como .env) e permissões.',
    howItWorks: 'Consulta a tabela de inodes do sistema Linux: -l exibe permissões, dono e tamanho; -a revela arquivos ocultos.',
    howItActs: 'Permite descobrir arquivos secretos (.env), scripts ocultos deixados por invasores e conferir se as permissões estão fechadas.',
    example: 'ls -la  ->  -rw------- 1 www-data .env',
    sampleCmd: 'ls -la',
  },
  {
    command: 'tree',
    category: 'Diretórios & Arquivos Linux',
    summary: 'Desenha a árvore completa de pastas e subarquivos do projeto na tela.',
    howItWorks: 'Percorre recursivamente os subdiretórios a partir da pasta atual e formata uma visão hierárquica visual.',
    howItActs: 'Ajuda o professor e o auditor a visualizar rapidamente onde ficam index.html, backend server.ts, logs e arquivos de configuração.',
    example: 'tree /var/www/sentinela-web',
    sampleCmd: 'tree',
  },
  {
    command: 'cat <arquivo>',
    category: 'Diretórios & Arquivos Linux',
    summary: 'Exibe na tela o conteúdo completo de um arquivo de texto, código ou configuração.',
    howItWorks: 'Lê os bytes do arquivo no disco e envia diretamente para a saída padrão do terminal (stdout).',
    howItActs: 'Usado para conferir configurações do Nginx (/etc/nginx/site), package.json ou auditar se chaves no .env estão protegidas.',
    example: 'cat /etc/nginx/site  |  cat .env',
    sampleCmd: 'cat .env',
  },
  {
    command: 'tail -n 5 <log>',
    category: 'Diretórios & Arquivos Linux',
    summary: 'Mostra as últimas linhas de um arquivo de log (registro de acessos e tentativas de invasão).',
    howItWorks: 'Salta direto para o final do arquivo no disco sem precisar carregar gigabytes de histórico na memória RAM.',
    howItActs: 'É assim que defensores veem em tempo real qual IP está tentando forçar login ou varrer pastas ocultas no servidor.',
    example: 'tail -n 5 /var/log/nginx/access.log',
    sampleCmd: 'tail /var/log/nginx/access.log',
  },
  {
    command: 'find <pasta> -name ...',
    category: 'Diretórios & Arquivos Linux',
    summary: 'Procura arquivos pelo nome ou extensão dentro de qualquer árvore de diretórios.',
    howItWorks: 'Varre o sistema de arquivos testando cada arquivo contra o filtro informado (como *.env ou *.sh).',
    howItActs: 'Essencial na auditoria para localizar arquivos sensíveis esquecidos fora do lugar ou scripts suspeitos em /var/www.',
    example: 'find /var/www -name *.ts',
    sampleCmd: 'find /var/www -name *.env',
  },
  {
    command: 'grep "<termo>" <arquivo>',
    category: 'Diretórios & Arquivos Linux',
    summary: 'Filtra e destaca linhas exatas dentro de logs ou códigos que contenham uma palavra ou IP suspeito.',
    howItWorks: 'Lê linha por linha aplicando busca por padrão de texto e imprime apenas as linhas correspondentes.',
    howItActs: 'Permite rastrear em segundos todas as tentativas de erro 401/403 ou ataques vindos de um IP específico nos logs.',
    example: 'grep 401 /var/log/nginx/access.log',
    sampleCmd: 'grep 401 /var/log/nginx/access.log',
  },
  {
    command: 'chmod 600 <arquivo>',
    category: 'Diretórios & Arquivos Linux',
    summary: 'Altera as permissões de leitura/escrita/execução de um arquivo para trancar segredos.',
    howItWorks: 'Define os bits de permissão POSIX: 6 (ler+escrever) apenas para o dono; 0 e 0 bloqueiam grupo e visitantes.',
    howItActs: 'Tranca arquivos como .env ou chaves privadas SSH para que nenhum outro usuário ou processo comum consiga ler senhas.',
    example: 'chmod 600 .env',
    sampleCmd: 'chmod 600 .env',
  },
  {
    command: 'chown <usuario> <pasta>',
    category: 'Diretórios & Arquivos Linux',
    summary: 'Define qual usuário e grupo do Linux é dono da pasta do site (ex: www-data).',
    howItWorks: 'Atualiza os metadados de UID/GID proprietários dos arquivos no sistema de arquivos.',
    howItActs: 'Garante o Princípio do Menor Privilégio: a pasta do site pertence ao usuário web restrito, nunca ao root.',
    example: 'chown www-data:www-data /var/www/sentinela-web',
    sampleCmd: 'chown www-data:www-data /var/www/sentinela-web',
  },
  {
    command: 'whoami / id',
    category: 'Diretórios & Arquivos Linux',
    summary: 'Mostra com qual usuário e nível numérico de privilégio (UID) o terminal está operando.',
    howItWorks: 'Consulta o UID efetivo do processo do terminal no kernel Linux. UID 0 é root (poder absoluto).',
    howItActs: 'Ensina a verificar imediatamente se o serviço web está seguro (www-data) ou perigosamente rodando como root.',
    example: 'whoami  |  id',
    sampleCmd: 'id',
  },
  {
    command: 'ps aux',
    category: 'Diretórios & Arquivos Linux',
    summary: 'Lista todos os programas e serviços rodando na memória RAM do servidor neste instante.',
    howItWorks: 'Lê a pasta virtual /proc do kernel Linux e exibe usuário, PID, consumo de CPU/RAM e comando executado.',
    howItActs: 'Serve para confirmar se Nginx e Node.js estão ativos e detectar processos ocultos suspeitos (como mineradores ou shells reversos).',
    example: 'ps aux',
    sampleCmd: 'ps aux',
  },
  {
    command: 'ss -tulpn',
    category: 'Rede, Portas & Firewall',
    summary: 'Lista todas as portas TCP/UDP abertas escutando conexões no servidor neste exato momento.',
    howItWorks: 'Consulta direto os sockets do kernel Linux (-t TCP, -u UDP, -l ouvindo, -p programa, -n portas numéricas).',
    howItActs: 'Revela em 1 segundo se portas críticas como 3306 (banco) ou 5555 (Android) estão expostas para toda a internet (0.0.0.0).',
    example: 'ss -tulpn',
    sampleCmd: 'ss -tulpn',
  },
  {
    command: 'ufw status',
    category: 'Rede, Portas & Firewall',
    summary: 'Exibe todas as regras ativas do firewall do servidor (o que está ALLOW e o que está DENY).',
    howItWorks: 'Lê as cadeias do filtro de pacotes netfilter/iptables gerenciadas pelo UFW (Uncomplicated Firewall).',
    howItActs: 'Permite auditar rapidamente se apenas as portas necessárias (443/80/22) estão liberadas.',
    example: 'ufw status',
    sampleCmd: 'ufw status',
  },
  {
    command: 'ufw deny <porta>',
    category: 'Rede, Portas & Firewall',
    summary: 'Fecha imediatamente uma porta de rede no firewall contra conexões vindas da internet.',
    howItWorks: 'Insere uma regra DROP/DENY no kernel antes que pacotes externos alcancem o programa naquela porta.',
    howItActs: 'Neutraliza tentativas de invasão em portas como 23 (Telnet), 21 (FTP), 3306 (MySQL) e 5555 (ADB Android).',
    example: 'ufw deny 3306',
    sampleCmd: 'ufw deny 3306',
  },
  {
    command: 'nmap <alvo>',
    category: 'Rede, Portas & Firewall',
    summary: 'Faz varredura ativa de portas TCP para enxergar o servidor pelos olhos de um auditor externo.',
    howItWorks: 'Envia pacotes de sondagem (SYN) para cada porta e analisa se o servidor responde aberto, fechado ou filtrado.',
    howItActs: 'Usado por Pentesters Éticos para validar se o firewall realmente bloqueou as portas que deveriam estar fechadas.',
    example: 'nmap localhost',
    sampleCmd: 'nmap localhost',
  },
  {
    command: 'fail2ban-client status',
    category: 'Rede, Portas & Firewall',
    summary: 'Mostra quantos IPs atacantes foram banidos automaticamente por errar senha em força bruta.',
    howItWorks: 'O Fail2Ban vigia /var/log/auth.log e nginx logs; ao detectar várias falhas seguidas, bloqueia o IP no firewall.',
    howItActs: 'Paralisa automaticamente robôs que tentam descobrir senhas de SSH ou painel administrativo.',
    example: 'fail2ban-client status',
    sampleCmd: 'fail2ban-client status',
  },
  {
    command: 'dig <dominio>',
    category: 'Rede, Portas & Firewall',
    summary: 'Consulta o DNS público real para descobrir para qual endereço IP um domínio aponta.',
    howItWorks: 'Envia uma consulta DNS real na porta 53 para obter registros A (IPv4) do servidor hospedado.',
    howItActs: 'Permite identificar se o site está atrás de uma CDN/WAF protetora (como Cloudflare) ou com IP de origem exposto.',
    example: 'dig google.com',
    sampleCmd: 'dig google.com',
  },
  {
    command: 'curl -I <https://url>',
    category: 'Rede, Portas & Firewall',
    summary: 'Faz requisição HTTP/HTTPS real e mostra apenas os cabeçalhos de resposta e segurança do servidor.',
    howItWorks: 'Executa o handshake TCP/TLS real e envia um método HEAD ao servidor web alvo.',
    howItActs: 'Confirma na prática se HSTS, Content-Security-Policy e X-Frame-Options estão configurados corretamente.',
    example: 'curl -I https://google.com',
    sampleCmd: 'curl -I https://google.com',
  },
  {
    command: 'adb devices',
    category: 'Celular Android & Auditoria',
    summary: 'Lista smartphones Android conectados ao computador via cabo USB ou rede TCP/IP.',
    howItWorks: 'Comunica-se com o daemon ADB (porta local 5037) para verificar autorizações RSA do aparelho.',
    howItActs: 'Detecta imediatamente se algum celular deixou a perigosa porta ADB Wi-Fi 5555 exposta na rede.',
    example: 'adb devices',
    sampleCmd: 'adb devices',
  },
  {
    command: 'adb usb',
    category: 'Celular Android & Auditoria',
    summary: 'Força o Android a desligar a depuração sem fio (porta 5555) e aceitar apenas cabo USB.',
    howItWorks: 'Reinicia o processo adbd no smartphone no modo exclusivo USB, encerrando o listener TCP na porta 5555.',
    howItActs: 'Fecha na hora a brecha mais comum de invasão remota contra celulares Android em redes Wi-Fi.',
    example: 'adb usb',
    sampleCmd: 'adb usb',
  },
];

export interface TerminalVisualItem {
  id: string;
  title: string;
  subtitle: string;
  imageUrl: string;
  commandsShown: string;
  caption: string;
}

export const TERMINAL_VISUAL_GALLERY: TerminalVisualItem[] = [
  {
    id: 'vis-linux-dirs',
    title: '1. Acesso a Diretórios Linux & Proteção de Arquivos (/var/www)',
    subtitle: 'Navegação real com pwd, cd, ls -la e chmod 600 .env',
    imageUrl: '/src/assets/images/terminal_linux_diretorios_1796524205404.jpg',
    commandsShown: 'pwd  •  cd /var/www/sentinela-web  •  ls -la  •  chmod 600 .env',
    caption:
      'Mostra onde o código do site mora no servidor (/var/www/), como listar arquivos ocultos (.env) e como trancar permissões para que apenas o dono leia senhas.',
  },
  {
    id: 'vis-portas-firewall',
    title: '2. Inspeção de Portas Abertas & Bloqueio no Firewall (ss / ufw)',
    subtitle: 'Fluxo de pacotes entre cliente, firewall UFW e serviços do servidor',
    imageUrl: '/src/assets/images/passo_dois_portas_tcp_1796510234754.jpg',
    commandsShown: 'ss -tulpn  •  ufw status  •  ufw deny 3306  •  nmap localhost',
    caption:
      'Ilustra cada porta TCP como uma entrada do servidor: apenas 443 (HTTPS) deve receber público externo enquanto banco de dados (3306) e Telnet (23) ficam bloqueados.',
  },
  {
    id: 'vis-android-adb',
    title: '3. Terminal Android (ADB / Termux) & Fechamento da Porta 5555',
    subtitle: 'Auditoria direta de celular conectado contra acesso não autorizado',
    imageUrl: '/src/assets/images/terminal_android_adb_1796524205304.jpg',
    commandsShown: 'adb devices  •  adb usb  •  whoami (u0_a241)',
    caption:
      'Demonstra como verificar se a depuração sem fio (porta 5555) ficou ativa no Android e como o comando adb usb devolve o aparelho ao modo seguro por cabo.',
  },
  {
    id: 'vis-dns-http',
    title: '4. Rastreamento DNS & Cabeçalhos HTTPS Reais (dig & curl -I)',
    subtitle: 'Da tradução do nome até a resposta TLS do servidor hospedado',
    imageUrl: '/src/assets/images/terminal_http_dns_rede_1796524206214.jpg',
    commandsShown: 'dig google.com  •  curl -I https://google.com',
    caption:
      'Exibe o caminho real: dig revela o IP público do servidor e curl -I inspeciona os cabeçalhos HSTS, CSP e X-Frame-Options devolvidos na porta 443.',
  },
];

export interface TerminalVideoStep {
  command: string;
  output: string;
  narration: string;
}

export interface TerminalVideoLesson {
  id: string;
  title: string;
  durationLabel: string;
  environment: 'linux' | 'android' | 'mac';
  initialCwd: string;
  nextCwdPerStep: string[];
  description: string;
  steps: TerminalVideoStep[];
}

export const TERMINAL_VIDEO_LESSONS: TerminalVideoLesson[] = [
  {
    id: 'vid-linux-dirs',
    title: 'Vídeo 1 · Entrando nos Diretórios do Site Linux e Protegendo o .env',
    durationLabel: '6 passos · Linux Servidor',
    environment: 'linux',
    initialCwd: '/home/raimundo',
    nextCwdPerStep: [
      '/home/raimundo',
      '/var/www/sentinela-web',
      '/var/www/sentinela-web',
      '/var/www/sentinela-web',
      '/var/www/sentinela-web',
      '/var/www/sentinela-web',
    ],
    description: 'Veja passo a passo como entrar na pasta real onde o site fica hospedado, inspecionar arquivos ocultos e blindar permissões.',
    steps: [
      {
        command: 'pwd',
        output: '/home/raimundo',
        narration: 'Passo 1: "pwd" confirma que começamos dentro da pasta pessoal do administrador (/home/raimundo).',
      },
      {
        command: 'cd /var/www/sentinela-web',
        output: 'Diretório alterado para /var/www/sentinela-web',
        narration: 'Passo 2: "cd /var/www/sentinela-web" entra na pasta padrão Linux onde moram os códigos do site hospedado.',
      },
      {
        command: 'ls -la',
        output: 'drwxr-xr-x  dist/\n-rw-r--r--  server.ts\n-rw-r--r--  package.json\n-rw-r--r--  .env  (ATENÇÃO: legível por outros usuários!)',
        narration: 'Passo 3: "ls -la" lista arquivos ocultos e revela que o arquivo .env está com permissão aberta (644).',
      },
      {
        command: 'chmod 600 .env',
        output: 'Permissões de .env alteradas para -rw------- (600)',
        narration: 'Passo 4: "chmod 600 .env" tranca o arquivo de chaves para que apenas o proprietário leia e escreva.',
      },
      {
        command: 'ls -la .env',
        output: '-rw------- 1 www-data www-data 412 .env',
        narration: 'Passo 5: Confirmado! Apenas o dono (www-data) possui acesso "-rw-------" ao arquivo .env.',
      },
      {
        command: 'tree',
        output: '/var/www/sentinela-web/\n├── dist/ (HTML, CSS e JS compilados)\n├── server.ts (API Backend Express)\n├── package.json\n└── .env (Chaves secretas trancadas)',
        narration: 'Passo 6: "tree" mostra toda a estrutura limpa e organizada para apresentar aos alunos.',
      },
    ],
  },
  {
    id: 'vid-firewall-ports',
    title: 'Vídeo 2 · Descobrindo Portas Abertas e Fechando Brechas no Firewall',
    durationLabel: '5 passos · Rede & Firewall',
    environment: 'linux',
    initialCwd: '/var/www/sentinela-web',
    nextCwdPerStep: [
      '/var/www/sentinela-web',
      '/var/www/sentinela-web',
      '/var/www/sentinela-web',
      '/var/www/sentinela-web',
      '/var/www/sentinela-web',
    ],
    description: 'Assista como o administrador identifica portas críticas expostas e bloqueia ataques usando ss e ufw.',
    steps: [
      {
        command: 'whoami',
        output: 'www-data (usuário web sem privilégio root)',
        narration: 'Passo 1: Conferimos que o servidor web não está rodando como root, evitando risco máximo em caso de falha.',
      },
      {
        command: 'ss -tulpn',
        output: '23/tcp    Telnet   OPEN   Crítica\n443/tcp   HTTPS    OPEN   Segura TLS\n3306/tcp  MySQL    OPEN   Crítica (Banco exposto!)\n5555/tcp  ADB      OPEN   Crítica',
        narration: 'Passo 2: "ss -tulpn" mostra que as portas 23 (Telnet) e 3306 (Banco de dados) ficaram abertas por descuido!',
      },
      {
        command: 'ufw deny 23',
        output: 'Regra aplicada: Porta 23/tcp BLOQUEADA (DENY IN).',
        narration: 'Passo 3: Fechamos a porta 23 (Telnet sem criptografia) instantaneamente no firewall.',
      },
      {
        command: 'ufw deny 3306',
        output: 'Regra aplicada: Porta 3306/tcp BLOQUEADA (DENY IN).',
        narration: 'Passo 4: Fechamos a porta 3306 do banco para impedir que invasores tentem baixar tabelas pela internet.',
      },
      {
        command: 'ufw status',
        output: 'Estado: ativo\n443/tcp (HTTPS) -> ALLOW IN Anywhere\n23/tcp (Telnet) -> DENY IN  Anywhere\n3306/tcp (MySQL)-> DENY IN  Anywhere',
        narration: 'Passo 5: O firewall agora permite apenas HTTPS (443) de fora, mantendo o servidor blindado.',
      },
    ],
  },
  {
    id: 'vid-logs-audit',
    title: 'Vídeo 3 · Investigando Logs de Ataque no Diretório /var/log/nginx',
    durationLabel: '5 passos · Forense & Processos',
    environment: 'linux',
    initialCwd: '/var/www/sentinela-web',
    nextCwdPerStep: [
      '/var/log/nginx',
      '/var/log/nginx',
      '/var/log/nginx',
      '/var/log/nginx',
      '/var/log/nginx',
    ],
    description: 'Aprenda a entrar na pasta de logs, filtrar tentativas de invasão com grep e conferir bloqueio no Fail2Ban.',
    steps: [
      {
        command: 'cd /var/log/nginx',
        output: 'Diretório alterado para /var/log/nginx',
        narration: 'Passo 1: Entramos no diretório /var/log/nginx onde o servidor web registra cada pedido recebido.',
      },
      {
        command: 'tail -n 5 access.log',
        output: '185.220.101.4 "POST /api/admin/login" 401\n185.220.101.4 "POST /api/admin/login" 401\n177.92.14.88  "GET /index.html" 200',
        narration: 'Passo 2: "tail" revela rapidamente tentativas repetidas de erro 401 (senha errada) vindas de um IP externo.',
      },
      {
        command: 'grep 401 access.log',
        output: '[FILTRO] 185.220.101.4 -> 14 tentativas bloqueadas com HTTP 401/429.',
        narration: 'Passo 3: "grep 401" isola todas as linhas suspeitas para descobrir exatamente quem atacou o painel.',
      },
      {
        command: 'ps aux',
        output: 'PID 102 www-data  node server.ts\nPID 118 www-data  nginx: worker process\nPID 204 root      fail2ban-server',
        narration: 'Passo 4: "ps aux" confirma que apenas os processos legítimos (Node, Nginx e Fail2Ban) estão rodando na memória.',
      },
      {
        command: 'fail2ban-client status',
        output: 'Jails ativos: sshd, nginx-limit-req | Total banidos hoje: 1 IP bloqueado (185.220.101.4)',
        narration: 'Passo 5: O Fail2Ban baniu o IP atacante automaticamente antes que conseguisse insistir na senha.',
      },
    ],
  },
  {
    id: 'vid-android-network',
    title: 'Vídeo 4 · Blindando Celular Android (ADB) + Checando DNS e HTTPS Reais',
    durationLabel: '4 passos · Mobile & Web',
    environment: 'android',
    initialCwd: '/data/data/com.termux/files/home',
    nextCwdPerStep: [
      '/data/data/com.termux/files/home',
      '/data/data/com.termux/files/home',
      '/data/data/com.termux/files/home',
      '/data/data/com.termux/files/home',
    ],
    description: 'Mostra como verificar se o celular está exposto na porta 5555 e validar DNS + cabeçalhos HTTPS reais.',
    steps: [
      {
        command: 'adb devices',
        output: 'List of devices attached\nR58X109ANDROID  device  ALERTA: ADB TCP 5555 ATIVO',
        narration: 'Passo 1: "adb devices" detecta que o aparelho está com a depuração via Wi-Fi (porta 5555) perigosamente ligada.',
      },
      {
        command: 'adb usb',
        output: 'restarting in USB mode -> Porta ADB Wi-Fi (5555) desativada com sucesso.',
        narration: 'Passo 2: "adb usb" desliga a porta 5555 na hora e restringe a comunicação somente ao cabo físico USB.',
      },
      {
        command: 'dig google.com',
        output: ';; ANSWER SECTION:\ngoogle.com.  300  IN  A  142.250.xxx.xxx',
        narration: 'Passo 3: "dig" consulta o DNS real e traduz o nome do domínio para o IP do servidor onde ele está hospedado.',
      },
      {
        command: 'curl -I https://google.com',
        output: 'HTTP/200 OK\nstrict-transport-security: max-age=31536000\nx-frame-options: SAMEORIGIN',
        narration: 'Passo 4: "curl -I" testa a porta 443 real e confirma que o servidor responde com HTTPS e cabeçalhos de proteção ativos.',
      },
    ],
  },
];

