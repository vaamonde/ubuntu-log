'use strict';
// Registro de parsers. Cada log tem seu próprio parser e sua própria descrição/ajuda.
const { parseSyslogHeader, splitProg, sevByKeywords, trimRaw } = require('../util');
const sys = require('./syslog');
const ufw = require('./ufw');
const tcpw = require('./tcpw');
const audit = require('./auditd');
const f2b = require('./fail2ban');
const aide = require('./aide');
<<<<<<< HEAD
const aa = require('./apparmor');
=======
>>>>>>> fae5d22bce45311058933ebf95e641be764061ab

function generic(line, ctx) {
  const h = parseSyslogHeader(line, ctx.now);
  if (!h) return null;
  const p = splitProg(h.rest);
  const sev = sevByKeywords(p.msg);
  return { t: h.t, host: h.host, prog: p.prog, pid: p.pid, cat: sev === 'info' ? 'other' : 'sys_alert', sev, ip: '', user: '', sport: 0, dport: 0, proto: '', msg: p.msg, x: null, raw: trimRaw(line) };
}

const registry = {
  ufw: {
    name: 'UFW (firewall)', defaultPath: '/var/log/ufw.log', parse: ufw.parse,
    about: 'Registros do firewall UFW (netfilter) gravados pelo kernel/rsyslog quando o log do UFW está ligado. Cada linha mostra a ação ([UFW BLOCK], [UFW ALLOW], [UFW LIMIT BLOCK]), a interface, origem/destino, protocolo e portas.',
    watch: ['Muitos BLOCK vindos de um mesmo IP em portas diferentes = varredura de portas (port scan).', 'LIMIT BLOCK = regra "ufw limit" (normalmente SSH) acionada por excesso de conexões.', 'Tráfego BLOCK para portas de serviços internos (3306, 5432, 6379, 27017) = alguém sondando bancos expostos.'],
    setup: ['Ligar o log: sudo ufw logging medium (low | medium | high | full).', 'O arquivo é criado pelo rsyslog (/etc/rsyslog.d/20-ufw.conf). Se não existir, verifique se o rsyslog está instalado e ativo.', 'Permissões típicas: -rw-r----- syslog:adm (usuário do painel precisa estar no grupo adm).']
  },
  auth: {
    name: 'OpenSSH / autenticação (auth.log)', defaultPath: '/var/log/auth.log', parse: sys.auth,
    about: 'Eventos de autenticação do sistema: sshd (logins aceitos/falhos, usuários inválidos, desconexões), sudo, su, PAM e gerenciamento de usuários (useradd, passwd...).',
    watch: ['Failed password / Invalid user em rajada = força bruta ou password spraying.', 'Accepted ... de um IP que antes falhou várias vezes = possível comprometimento.', 'Login direto de root por SSH, comandos sudo sensíveis, "NOT in sudoers" e criação de usuários/grupos privilegiados.'],
    setup: ['Requer rsyslog (sudo apt install rsyslog); sem ele o Ubuntu grava só no journal (journalctl -u ssh).', 'Para mais detalhe do sshd: LogLevel VERBOSE em /etc/ssh/sshd_config (registra fingerprint da chave usada).', 'Permissões típicas: -rw-r----- syslog:adm.']
  },
  syslog: {
    name: 'Syslog (Rsyslog) — log geral', defaultPath: '/var/log/syslog', parse: sys.syslog,
    about: 'Log geral do sistema gravado pelo Rsyslog (e encaminhado pelo journald com ForwardToSyslog). O painel reconhece sshd/sudo/PAM (como no auth.log), UFW e AppArmor (apparmor="DENIED"), e também a saúde da própria infraestrutura de logs: reinício/erro do rsyslogd, perda de mensagens (rate-limit, "Suppressed N messages", "Missed N kernel messages"), "message repeated N times", erros do logrotate, journal corrompido e mudanças de relógio. O restante é classificado por palavras-chave (erros, segfault, OOM etc.). Também extrai a versão do kernel e do Rsyslog.',
    watch: ['Escuta de rede no rsyslog (imudp/imtcp/imrelp, portas 514/6514): o servidor NÃO deve receber logs pela rede — severidade ALTA.', 'Perda de mensagens (rate-limit, journald suprimindo, kernel perdendo mensagens): pode ocultar um ataque ou um flood de logs.', '"message repeated N times": indica RepeatedMsgReduction ligado — esconde a contagem real de tentativas de força bruta (deixe off).', 'Silêncio incomum: ausência de eventos recentes pode significar rsyslog parado ou log apagado/rotacionado indevidamente.', 'Mudança brusca de relógio: embaralha a linha do tempo da investigação.', 'Mensagens "sys_alert": segfault, OOM-killer, erros de disco, serviços falhando.'],
    setup: ['Arquivo grande e muito ruidoso: use filtros por programa/categoria e o limite de tamanho em Configurações.', 'Validar a configuração do rsyslog: sudo rsyslogd -N1. Teste ponta a ponta: logger -t TESTE-SYSLOG "teste" e grep TESTE-SYSLOG /var/log/syslog.', 'Confirme que não há escuta de rede: sudo ss -lntup | grep -E ":(514|6514)" (deve ficar vazio).', 'Permissões típicas: -rw-r----- syslog:adm (o usuário do painel precisa estar no grupo adm). Logrotate: /etc/logrotate.d/rsyslog e /etc/logrotate.d/tcpwrappers (create 0640 syslog adm / root adm).', 'Eventos duplicados do auth.log/kern.log são removidos automaticamente no Dashboard consolidado.']
  },
  tcpw_deny: {
    name: 'TCP-Wrappers — Deny', defaultPath: '/var/log/deny.log', parse: tcpw.deny,
    about: 'Conexões NEGADAS por /etc/hosts.deny, registradas pelo comando spawn no formato configurado (data UTC | Serviço Local | Porta Local | Host Local | Hostname | Host Remoto | Porta Remota | Processo).',
    watch: ['IPs recorrentes sendo negados = alvo de varredura/ataque ao serviço protegido.', 'Compare com o UFW e o Fail2Ban: o mesmo IP aparecendo nas três fontes confirma insistência.'],
    setup: ['Exemplo em /etc/hosts.deny: sshd : ALL : spawn /bin/echo "$(date -u) | Serviço Local %d | Porta Local %R | Host Local %A | Hostname %N | Host Remoto %c | Porta Remota %r | Processo Local %p" >> /var/log/deny.log', 'Nem todo código % existe no tcp_wrappers: %R e %r não constam em hosts_access(5) e podem sair vazios/literais (o painel trata como vazio).', 'Confirme se o seu sshd usa libwrap: ldd $(which sshd) | grep wrap (versões recentes do Debian/Ubuntu podem não ter suporte).', 'Crie o arquivo com permissão de escrita ao usuário que executa o spawn e leitura ao painel (ex.: root:adm 0640).']
  },
  tcpw_allow: {
    name: 'TCP-Wrappers — Allow (SSH)', defaultPath: '/var/log/allow-ssh.log', parse: tcpw.allow,
    about: 'Conexões PERMITIDAS por /etc/hosts.allow, no mesmo formato do deny.log. Serve como trilha de quem realmente chegou ao serviço.',
    watch: ['Origens inesperadas (países/redes que não deveriam acessar) autorizadas.', 'Picos de conexões permitidas fora do horário habitual.'],
    setup: ['Exemplo em /etc/hosts.allow: sshd : 10.0.0.0/8 : spawn /bin/echo "$(date -u) | Serviço Local %d | ... " >> /var/log/allow-ssh.log', 'Mesmas observações do deny.log sobre %R/%r.']
  },
  audit: {
    name: 'Auditd', defaultPath: '/var/log/audit/audit.log', parse: audit.parse,
    about: 'Trilha de auditoria do kernel (auditd): chamadas de sistema, execução de comandos, logins, alterações de contas e configuração. Cada registro tem type=, carimbo em epoch e pares chave=valor.',
    watch: ['res=failed / success=no em USER_LOGIN, USER_AUTH e USER_ACCT.', 'ANOM_*, AVC/APPARMOR_DENIED e CONFIG_CHANGE (alteração das regras de auditoria).', 'Execução a partir de /tmp, /var/tmp ou /dev/shm e uso de ferramentas como nc, nmap, tcpdump.', 'ADD_USER/DEL_USER e mudanças de grupo.'],
    setup: ['Permissões padrão: /var/log/audit é 0700 e audit.log é root:root 0600 — o painel precisa de acesso explícito (veja o botão Validar).', 'Opção 1: log_group = adm em /etc/auditd.conf e chmod g+rx /var/log/audit. Opção 2: setfacl -m u:USUARIO:rx /var/log/audit && setfacl -m u:USUARIO:r /var/log/audit/audit.log.', 'Sem regras o auditd registra pouco. Exemplo: sudo auditctl -a always,exit -F arch=b64 -S execve -k exec. Para persistir, use /etc/audit/rules.d/.']
  },
  fail2ban: {
    name: 'Fail2Ban', defaultPath: '/var/log/fail2ban.log', parse: f2b.parse,
    about: 'Ações do Fail2Ban: Found (falha detectada), Ban/Unban (bloqueio e liberação de IP), Restore Ban e avisos/erros por jail.',
    watch: ['Ban repetido para o mesmo IP = reincidente (considere a jail recidive ou bantime.increment).', 'ERROR/WARNING = jail com problema (filtro quebrado, backend, ação falhando).', 'Quantidade de Found sem Ban = limites (maxretry/findtime) muito altos.'],
    setup: ['Status: sudo fail2ban-client status sshd.', 'Permissões típicas: -rw-r----- root:adm.', 'Datas são gravadas no horário local do servidor.']
  },
  aide: {
    name: 'AIDE (integridade de arquivos)', defaultPath: '/var/log/aide/aide.log', parseText: aide.parseText,
    parse: () => null,
    about: 'Relatórios do AIDE (Advanced Intrusion Detection Environment). O AIDE guarda uma "fotografia" (hashes, permissões, donos) dos arquivos e, a cada verificação (normalmente o cron dailyaidecheck), compara com o disco: arquivos adicionados, removidos e alterados. É a principal defesa contra adulteração silenciosa de binários e configurações (rootkits, backdoors, chaves SSH plantadas).',
    watch: ['Alterações em /etc/passwd, /etc/shadow, sudoers, /etc/ssh, authorized_keys, /boot e binários em /bin, /usr/bin, /sbin, /usr/sbin = severidade ALTA.', 'Conteúdo (hash) alterado em binário/biblioteca sem apt upgrade correspondente = suspeito. Compare com /var/log/dpkg.log e use dpkg -S <arquivo> e debsums -c.', 'Bit setuid/setgid adicionado, arquivos novos em /tmp, /var/tmp e /dev/shm.', 'Relatórios com ERRO (banco ausente/corrompido) ou ausência de relatórios recentes = a verificação deixou de rodar.'],
    setup: ['Instalar: sudo apt install aide aide-common. Criar o banco inicial: sudo aideinit (ou sudo aide --init) e ativar: sudo cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db.', 'Verificação diária: /etc/cron.daily/dailyaidecheck (grava em /var/log/aide/aide.log). Manual: sudo aide --check | sudo tee -a /var/log/aide/aide.log.', 'Depois de mudanças legítimas (apt upgrade, edição de configuração) atualize o banco: sudo aide --update e substitua o aide.db. Guarde uma cópia do banco em local somente leitura/offline.', 'Permissões típicas: /var/log/aide é root:adm 0750 e aide.log 0640 — o usuário do painel precisa estar no grupo adm (use Validar).']
  },
<<<<<<< HEAD
  apparmor: {
    name: 'AppArmor (kern.log)', defaultPath: '/var/log/kern.log', parse: aa.parseKern,
    about: 'Controle de acesso obrigatório (MAC) do Ubuntu. Cada vez que um perfil NEGA (DENIED) uma ação — abrir arquivo, executar, ptrace, capability, rede, mount — o kernel registra operation, class, profile, name, comm, requested_mask e denied_mask. Em modo complain o evento aparece como ALLOWED (só avisa, não bloqueia). Este painel lê o kern.log e também incorpora os eventos AppArmor encontrados no audit.log (type=AVC / APPARMOR_*) e no syslog, sem duplicar. Linhas de UFW e alertas do kernel do kern.log também são reconhecidos.',
    watch: ['DENIED em /etc/shadow, sudoers, /etc/ssh, ~/.ssh, /root, docker.sock, /proc/*/mem ou com ptrace/capability/mount = ALTA (processo confinado tentando algo muito fora do normal: possível exploração/escape).', 'Execução negada a partir de /tmp, /var/tmp ou /dev/shm.', 'ALLOWED = perfil em modo complain (não está protegendo). Volte para enforce: sudo aa-enforce /etc/apparmor.d/<perfil>.', 'profile_remove / erro ao carregar perfis = perfil removido ou apparmor.service com falha (proteção desligada).', 'Negações de userns_create: restrição de user namespaces (Ubuntu 24.04+); normalmente é só um aplicativo sem perfil — ajuste com perfil em vez de desligar a proteção.', 'Perfis de snap (snap.*) geram muito ruído de baixo risco.'],
    setup: ['Estado dos perfis: sudo aa-status (enforce / complain / unconfined).', 'Com o auditd ativo, as negações vão para /var/log/audit/audit.log (type=AVC); sem ele, para o kern.log/journal. Por isso o painel junta as duas origens.', 'Entender uma negação e ajustar o perfil: sudo aa-logprof; ver no journal: sudo journalctl -k | grep apparmor=DENIED.', 'Regras "deny" explícitas só geram log com a palavra "audit deny" no perfil.', 'Permissões típicas do kern.log: -rw-r----- syslog:adm (grupo adm). Se o arquivo não existir, ative a regra kern.* no /etc/rsyslog.d/50-default.conf.', 'Monitoramento de mudanças: chave apparmor_changes no auditd e /etc/apparmor.d no AIDE (veja o curso 09-logging/02-ConfigurandoAppArmor).']
  },
=======
>>>>>>> fae5d22bce45311058933ebf95e641be764061ab
  generic: {
    name: 'Genérico (syslog)', defaultPath: '', parse: generic,
    about: 'Para qualquer arquivo em formato syslog. As linhas são classificadas apenas por palavras-chave.',
    watch: ['Use a busca livre para procurar termos específicos.'], setup: []
  }
};

function meta() {
  return Object.entries(registry).map(([id, p]) => ({ id, name: p.name, defaultPath: p.defaultPath, about: p.about, watch: p.watch, setup: p.setup }));
}

module.exports = { registry, meta };
