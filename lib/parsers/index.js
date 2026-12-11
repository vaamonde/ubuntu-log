'use strict';
// Registro de parsers. Cada log tem seu próprio parser e sua própria descrição/ajuda.
const { parseSyslogHeader, splitProg, sevByKeywords, trimRaw } = require('../util');
const sys = require('./syslog');
const ufw = require('./ufw');
const tcpw = require('./tcpw');
const audit = require('./auditd');
const f2b = require('./fail2ban');
const aide = require('./aide');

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
    name: 'OpenSSH / syslog geral', defaultPath: '/var/log/syslog', parse: sys.syslog,
    about: 'Log geral do sistema. Aqui o painel reconhece mensagens do sshd/sudo/PAM (como no auth.log) e eventos UFW, e classifica o restante por palavras-chave (erros, segfault, OOM, etc.). Também extrai a versão do kernel quando o boot está no arquivo.',
    watch: ['Mensagens "sys_alert": segfault, OOM-killer, erros de disco, serviços falhando.', 'Eventos sshd duplicados do auth.log são removidos automaticamente no Dashboard consolidado.'],
    setup: ['Arquivo grande e muito ruidoso: use filtros por programa/categoria e o limite de tamanho em Configurações.', 'Permissões típicas: -rw-r----- syslog:adm.']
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
