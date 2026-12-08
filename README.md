# Ubuntu Log Auditor - Desenvolvido por: Robson Vaamonde (Vibe Coding - Anthropic Claude)

Painel web (HTML/CSS/JavaScript + servidor Node.js **sem dependências** e **sem banco de dados**) para ler, consolidar e auditar logs de segurança do Ubuntu Server:

| **Fonte** | **Arquivo padrão** |
|-----------|--------------------|
| **UFW** | `/var/log/ufw.log` |
| **OpenSSH (auth)** | `/var/log/auth.log` |
| **OpenSSH (syslog)** | `/var/log/syslog` |
| **TCP-Wrappers Deny / Allow** | `/var/log/deny.log` · `/var/log/allow-ssh.log` |
| **Auditd** | `/var/log/audit/audit.log` |
| **Fail2Ban** | `/var/log/fail2ban.log` |

> O navegador não lê `/var/log`; por isso há um pequeno servidor Node.js que roda **no próprio Ubuntu Server**, lê os arquivos, faz o parsing e entrega o painel.

## Instalação do Ubuntu Log Auditor no Ubuntu Server 26.04.x LTS

Requer Node.js 18+ (no Ubuntu 22.04 o pacote `nodejs` do apt é antigo: use NodeSource, `snap install node --classic` ou nvm).

```bash
#01 - Atualizando as Lista do Apt e Instalando as Dependências do Node.JS
sudo apt update
sudo apt install curl git vim
```
```bash
#02 - Adicionando o Source List do Node.JS no Ubuntu Server
curl -fsSL https://deb.nodesource.com/setup_26.x | sudo -E bash -
```
```bash
#03 - Atualizando as Lista do Apt com o Source List do Node.JS e instalado no Ubuntu Server
sudo apt update
sudo apt-get install nodejs
```
```bash
#04 - Verificando a versão instalado do Node.JS no Ubuntu Server
#opção do comando node: -v (version)
node -v
```
```bash
#05 - Acessando o diretório /opt (Optional) e Clonando o projeto do Github no Ubuntu Server
cd /opt
sudo git clone https://github.com/vaamonde/ubuntu-log
```
```bash
#06 - Iniciando o serviço do Ubuntu Log Auditor com usuário Root no Ubuntu Server
#OBSERVAÇÃO IMPORTANTE: NÃO É RECOMENDO USAR O USUÁRIO ROOT PARA INICIAR A APLICAÇÃO
#NO UBUNTU, APENAS PARA EFEITO ACADÊMICO E TESTES DA APLICAÇÃO, PARA FINALIZAR A
#EXECUÇÃO PRESSIONE: CTRL + C
cd ubuntu-log/
sudo node server.js
```
```bash
#07 - Acessando a aplicação web do Ubuntu Log Auditor no Navegador
URL de acesso: http://SEU_ENDEREÇO_IPV4:10000
Usuário padrão: admin
Senha padrão: admin
```

## Como usar
- **Dashboard consolidado**: KPIs, linha do tempo, top IPs/usuários/portas/categorias, achados e tabela de eventos de todas as fontes ativas (eventos duplicados entre auth.log e syslog são contados uma vez).
- **Menu Logs**: uma página por fonte, com explicação do log, o que observar, dicas de configuração e os mesmos dashboards/filtros.
- **Filtros**: período, categoria, severidade, IP, usuário, porta e busca livre (`root -cron "Failed password" user:admin port:22 ip:203.0.113 cat:ssh src:auth`). Clique em qualquer IP/usuário/porta/categoria para filtrar; clique numa linha para ver o detalhe e a linha original.
- **Achados de segurança**: força bruta, login aceito após falhas, login root, spraying, port scan, reincidentes no Fail2Ban, sudo negado, criação de contas, execução em `/tmp`, ferramentas sensíveis (auditd), timeouts pré-auth, alertas do sistema. Limiares ajustáveis.
- **CVE / Vulnerabilidades**: busca online no NVD (com marcação CISA KEV), links para CVE.org, Ubuntu CVE Tracker, MITRE e Exploit-DB, componentes monitorados e versões detectadas nos logs. Cada achado traz “pistas de CVE” (arquivo editável `data/cve-rules.json`). **Logs não provam vulnerabilidade**: confirme versões (`dpkg -l`, `pro security-status`) e o status no Ubuntu CVE Tracker, pois o Ubuntu aplica correções sem mudar a versão upstream.
- **Configurações**: caminho/tipo/ativação de cada log, quantidade de arquivos rotacionados (`.1`, `.2.gz`…), limite de leitura, limiares, chave NVD, troca de senha, **Validar** (existência, permissões, formato) e **Enviar arquivo** (para analisar uma cópia do log).

## Dados (somente arquivos JSON em `data/`)
`config.json` (fontes e limiares), `users.json` (senhas com scrypt), `cve-rules.json`, `cve-cache.json`, `uploads/`.

## Formato TCP-Wrappers
`$(date -u) | Serviço Local %d | Porta Local %R | Host Local %A | Hostname %N | Host Remoto %c | Porta Remota %r | Processo Local %p`
O parser aceita a data do `date -u` em inglês e pt_BR. Atenção: `%R` e `%r` não constam em `hosts_access(5)` e podem sair vazios/literais — o painel os trata como vazios. Confirme também se o seu `sshd` usa libwrap (`ldd $(which sshd) | grep wrap`).

## Segurança do painel
Sessão com cookie HttpOnly/SameSite=Strict, limite de 5 falhas de login/15 min, cabeçalho anti-CSRF, CSP sem scripts inline, checagem de Host (anti DNS-rebinding), leitura restrita a `allowedRoots` (padrão `/var/log`), todo conteúdo de log escapado na tela (logs são entrada não confiável). **Troque a senha admin/admin no primeiro acesso.**

---

## EM DESENVOLVIMENTO - NÃO UTILIZAR AS OPÇÕES ABAIXO:

Teste sem tocar no servidor real: `npm run demo` (gera logs sintéticos em `samples/` e sobe na porta 8080 com dados em `data-demo/`).

### Acesso remoto seguro
Por padrão escuta só em `127.0.0.1`. Do seu computador: `ssh -L 8080:127.0.0.1:8080 usuario@servidor` e abra `http://localhost:8080`.
Para expor na rede: `HOST=0.0.0.0 ALLOWED_HOSTS=meu.dominio` e, de preferência, HTTPS (`TLS_KEY=… TLS_CERT=…` ou proxy reverso com `COOKIE_SECURE=1`).

Variáveis: `HOST`, `PORT`, `DATA_DIR` (padrão `./data`), `LOG_ROOT` (padrão `/var/log`), `ALLOWED_HOSTS`, `TLS_KEY`, `TLS_CERT`, `COOKIE_SECURE`.

### Permissões de leitura (não rode como root)
Crie um usuário dedicado e dê leitura apenas ao necessário:

```bash
sudo useradd -r -m -s /usr/sbin/nologin logaudit
sudo usermod -aG adm logaudit                       # ufw, auth, syslog, fail2ban (root:adm 0640)
sudo setfacl -m u:logaudit:rx /var/log/audit        # auditd (root:root 0700/0600 por padrão)
sudo setfacl -m u:logaudit:r  /var/log/audit/audit.log
sudo setfacl -d -m u:logaudit:r /var/log/audit      # ACL padrão: sobrevive à rotação
```
Em **Configurações → Validar arquivo** o painel mostra dono/modo, grupos do processo e o comando exato a executar para cada arquivo sem acesso.

Exemplo de serviço (`/etc/systemd/system/logauditor.service`):

```ini
[Unit]
Description=Ubuntu Log Auditor
After=network.target
[Service]
User=logaudit
Group=logaudit
SupplementaryGroups=adm
WorkingDirectory=/opt/ubuntu-log
ExecStart=/usr/bin/node server.js
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/opt/ubuntu-log/data
[Install]
WantedBy=multi-user.target
```