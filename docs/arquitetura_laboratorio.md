# Laboratório — Proxmox VE e Cisco DevNet Sandbox

Este documento descreve como o ambiente de testes do **Net Automation** foi estruturado para validar automação de rede e segurança multi-vendor sem comprometer ativos produtivos: o **Cisco DevNet Sandbox** para a Parte 1 (IOS XE / RESTCONF) e o **Proxmox VE** para a Parte 2 (FortiGate-VM e Palo Alto VM-Series em VPN IPsec IKEv2).

---

## 1. Visão Geral do Ambiente Híbrido

A validação do projeto foi dividida em dois núcleos complementares:

1. **Núcleo Cloud / Sandbox (Parte 1):** acesso a um switch **Cisco Catalyst 9300** (IOS XE) via HTTPS/RESTCONF (`YANG/JSON`) para operações de *hostname*, VLANs, persistência em NVRAM, backup local e auditoria de *drift*.
2. **Núcleo Virtualizado Local (Parte 2):** hipervisor **Proxmox VE** hospedando **FortiGate-VM** (`FortiOS 7.4.9`, build `2829`) e **Palo Alto VM-Series** (`PAN-OS 9.1.0`), interligados por túnel IPsec IKEv2/PSK e endereçamento de *loopback* (`/32`) para testes reais de convergência, autocura e idempotência.

```text
                    [ Host Local / Aplicação Flask ]
                         http://127.0.0.1:5000
                           /               \
            RESTCONF (443)/                 \ REST API (FGT) / XML API (PA)
                         v                   v
        [ Cisco DevNet Sandbox ]    [ Proxmox VE — vmbr1 / vmbr2 ]
         Catalyst 9300 (IOS XE)      ┌──────────────────────────┐
                                     │ FortiGate-VM (7.4.9)     │
                                     │ Mgmt/WAN: 172.17.1.3     │
                                     │ Loopback: 198.18.1.1/32  │
                                     │ ID: fgt-ipsec.lab        │
                                     └────────────┬─────────────┘
                                                  │ VPN_FGT_PA_LAB
                                                  │ (IKEv2 / PSK)
                                     ┌────────────┴─────────────┐
                                     │ Palo Alto VM (9.1.0)     │
                                     │ Mgmt: 172.17.1.8         │
                                     │ WAN:  172.17.1.99        │
                                     │ Loopback: 198.18.2.1/32  │
                                     │ ID: pa-ipsec.lab         │
                                     └──────────────────────────┘
```

---

## 2. Especificações Técnicas do Host e Acesso Remoto (Proxmox VE + Cloudflare)

* **Hypervisor e Kernel:** Proxmox VE (`pve-manager/9.3.1/4cbab754a7da645d`), kernel Linux `7.0.14-32-pve` (`x86_64`).
* **Processador:** Intel(R) Core(TM) i7-8565U @ 1.80GHz (1 socket, 4 núcleos físicos, 2 threads/core, 8 vCPUs).
* **Memória e Swap:** \~12 GB nominais (11 GiB visíveis no SO, com 8 GiB de swap em LVM).
* **Armazenamento e Particionamento:**
  * **NVMe principal (`KINGSTON SNVS500G`, 465.8 GiB):** partição EFI (`1022 MiB`, `/boot/efi`) e LVM `pve` (`pve-root` 94 GiB `ext4`, `pve-swap` 8 GiB e thin pool `pve-data` \~337.9 GiB para VMs/CTs, incluindo disco de VM `vm-1101`).
  * **Disco interno SATA (`WDC WD10SPZX-24Z10`, 931.5 GiB):** `sda1` (`ext4`, montado em `/mnt/HD-INT`).
  * **Disco externo USB (`Seagate Expansion`, 931.5 GiB):** `sdb1` (`ext4`, montado em `/mnt/HD-EXT`).
* **Rede e Segmentação no Host:** uplink Wi-Fi `wlp2s0` (`192.168.15.201/24`, gateway `192.168.15.1`) e bridges isoladas por um firewall OpenWrt com duas interfaces:
  * `vmbr1` (WAN): `172.17.0.1/24`, com rota estática para `172.17.1.0/24` via `172.17.0.2`.
  * `vmbr2` (LAN): isolada pelo firewall para controlar entradas e saídas da rede de servidores/laboratório.
* **Acesso Remoto (Cloudflare Mesh / WARP):** conectividade via rede mesh Cloudflare (`CloudflareWARP`, `100.96.0.7/32`) configurada no sistema operacional do hospedeiro, evitando exposição direta de portas e sem distribuir endereços de CGNAT às estações de trabalho.

---

## 3. Configuração da Cisco DevNet Sandbox (Parte 1)

* **Finalidade:** obter um alvo IOS XE realista com suporte a RESTCONF habilitado, evitando o custo e a complexidade de manter um hardware físico ou imagem corporativa de switch apenas para a Parte 1.
* **Acesso e pré-requisitos:** conectividade HTTPS (porta `443`) com `restconf` e `ip http secure-server` ativos, credenciais configuradas via `.env` (`SWITCH_HOST`, `SWITCH_PORT`, `SWITCH_USER`, `SWITCH_PASS`) e controle de TLS/timeout (`SWITCH_VERIFY_SSL`, `SWITCH_TIMEOUT`).
* **Uso no fluxo da aplicação:** leitura de estado operacional, aplicação seletiva de *hostname* e VLANs, *backup* em JSON com *timestamp*, salvamento em NVRAM e validação pós-alteração.

---

## 4. Funcionamento do Laboratório no Proxmox VE (Parte 2)

### Topologia e Endereçamento Validado

| Componente | Papel / Plataforma | Endereçamento / Identificadores |
| :--- | :--- | :--- |
| **FortiGate-VM** | `FortiOS v7.4.9` (`FGVMK6` / `vm_eval`) | Gerência/WAN: `172.17.1.3` (`port1`); Loopback: `198.18.1.1/32`; Local ID: `fgt-ipsec.lab` |
| **Palo Alto VM-Series** | `PAN-OS 9.1.0` (VM-Series) | Gerência: `172.17.1.8`; WAN: `172.17.1.99` (`ethernet1/1`); Loopback: `198.18.2.1/32` (`loopback.1`); Local ID: `pa-ipsec.lab` |
| **Túnel IPsec** | IKEv2/PSK (*route-based*) | Nome: `VPN_FGT_PA_LAB`; Zona: `VPN-IPSEC`; Interface lógica no PA-VM: `tunnel.1` |

### Fluxo Operacional no Proxmox

* As VMs compartilham a rede de gerência para acesso das APIs (`REST API` no FortiGate e `XML API` no Palo Alto) e da interface web Flask em `127.0.0.1:5000`.
* O orquestrador (`VpnOrchestrator`) executa **inspeção de *drift***, **exportação de backups** (`.conf` e `.xml`), **aplicação ordenada** (*candidate-config* no PA-VM → *running-config* no FortiGate → *commit* assíncrono no PA-VM) e **consulta de SAs** (IKE SA e IPsec SA).

---

## 5. Motivações das Escolhas Arquiteturais

* **Uso do Cisco DevNet Sandbox:** garante fidelidade de modelo YANG/RESTCONF do IOS XE sem exigir licenciamento ou rack físico dedicado.
* **Uso do Proxmox VE para firewalls:** permite *snapshots*, controle de recursos das VMs, isolamento de laboratório e reprodução fiel de falhas parciais e cenários de *rollback*.
* **Loopbacks `/32` como sub-redes protegidas:** isolam o teste fim a fim do plano de dados em alvos estáveis e determinísticos (faixa de benchmark RFC 2544 `198.18.0.0/15`), facilitando medições de RTT e perda de pacotes (`0%` nos dois sentidos).
* **Drivers nativos por fabricante (REST API + XML API):** evitam *scraping* frágil de CLI como caminho principal e permitem *drift check* estruturado + *commit* transacional no PA-VM.

---

## 6. Dificuldades Enfrentadas e Ações de Superação

1. **Restrição de `peertype one` e `peerid` no FortiOS 7.4.9 (erro `-61`):**
   * *Problema:* em túneis IKEv2 estáticos com PSK, `peertype one` e `peerid` falhavam na CLI (`Return code -61`) e eram ignorados pela REST API, gerando *drift* falso contínuo.
   * *Solução:* ajustar `FortiOsVpnDriver` para enviar `peertype: "any"` sem `peerid`, preservando `localid` (`fgt-ipsec.lab`) e cobrindo o payload em `tests/test_vpn_drivers.py`.
2. **Interfaces `loopback` incompatíveis com Zones no FortiOS:**
   * *Problema:* o FortiOS não permite incluir interfaces `loopback` dentro de Zones.
   * *Solução:* manter `VPN_FGT_PA_LAB` na zona `VPN-IPSEC` e referenciar a `loopback` diretamente nas *firewall policies* e na inspeção de *drift*.
3. **Limitação criptográfica da licença `vm_eval` (`FGVMEV`) e downgrade do Palo Alto (`11.0.0` → `9.1.0`):**
   * *Problema:* a licença de avaliação do FortiGate-VM restringiu a criptografia da Fase 1 à cifra legada `des`, impedindo o pareamento direto com o baseline `aes256` e gerando incompatibilidade com o conjunto mínimo exigido pela imagem inicial do Palo Alto VM-Series (`PAN-OS 11.0.0`).
   * *Solução:* realizar o *downgrade* do PAN-OS para `9.1.0` no laboratório, manter `aes256`/`sha256`/DH `14` como baseline em `.env.example` e emitir um *warning* não bloqueante em `validate_spec()` e na UI `/vpn` quando cifras legadas forem utilizadas exclusivamente no ambiente isolado.
4. **Acesso SSH legado ao PA-VM no Windows:**
   * *Problema:* clientes OpenSSH modernos rejeitam *host keys* `ssh-rsa` antigas por padrão.
   * *Solução:* restringir a exceção apenas ao host de laboratório diretamente no arquivo de configuração SSH (`~/.ssh/config`, equivalente a `%USERPROFILE%\.ssh\config` no Windows), evitando o uso manual de flags `-o` em cada conexão:

     ```sshconfig
     Host 172.17.1.8
         HostKeyAlgorithms +ssh-rsa
     ```

5. **Visibilidade de logs de tráfego na WebUI do PA-VM:**
   * *Problema:* apesar de *Hit Count* incrementar e de *Log at Session Start/End* estarem ativos, a exibição em **Monitor → Logs → Traffic** permaneceu restrita/pendente de auditoria local.
   * *Solução:* registrar como pendência operacional conhecida e validar o plano de dados via SAs (`IKE UP`/`IPsec UP`), *ping* bidirecional e testes de autocura.
6. **Rota estática no FortiOS apontando para interface de túnel IPsec (idempotência):**
   * *Problema:* após aplicar a configuração e subir o túnel (`IKE UP`/`IPsec UP`), o *dry-run* subsequente continuava acusando *drift* persistente em `router.static.gateway` (esperando `169.255.1.2` e encontrando `172.17.1.99`). Via `show router static`, confirmou-se que o FortiOS não grava nem aplica o parâmetro `gateway` quando a rota aponta diretamente para uma interface de túnel IPsec (`device "VPN_FGT_PA_LAB"`), diferentemente do Palo Alto, onde o `next-hop` é mantido.
   * *Solução:* remover o envio de `gateway` no payload da rota estática e a checagem de `router.static.gateway` em `FortiOsVpnDriver` (`app/drivers/fortios.py`), atualizando `tests/test_vpn_drivers.py` para garantir que o campo não seja enviado nem comparado. Com isso, o *dry-run* pós-execução voltou a retornar **IDEMPOTENTE (0 divergências)**.
7. **Campos de IP da interface de túnel na WebUI (override vs. fallback `.env`):**
   * *Problema:* `fgt_tunnel_ip` e `pa_tunnel_ip` existiam apenas como *fallback* via `.env` em `_build_tunnel_spec()`, sem exposição no formulário `/vpn`. Ao incluí-los no HTML com o atributo `required`, o navegador bloqueava o envio em branco para usar os valores padrão do `.env`.
   * *Solução:* expor os campos em `_default_vpn_form()` e `_parse_vpn_form()` (`app/web.py`) e em `app/templates/vpn.html` sem `required`, mantendo `placeholder` indicativo de preenchimento opcional (quando vazios, o backend assume automaticamente os IPs do `.env`) e cobrindo o *override* em `tests/test_vpn_web.py`.
8. **Tipagem estática (`Pylance`) nos testes e resolução do `.venv` no VS Code (Flatpak):**
   * *Problema:* erros de `reportAttributeAccessIssue` e `reportTypedDictNotRequiredAccess` em `tests/test_vpn_web.py` ao usar `dict[str, object]` e `TypedDict(total=False)`, além de `reportMissingImports` para `flask` e `pytest` devido ao workspace aberto na pasta pai (`github`) e ao sandbox do VS Code em Flatpak não resolver automaticamente o symlink `.venv/bin/python`.
   * *Solução:* padronizar `captured: dict[str, Any] = {}` nos testes (preservando os `assert` uniformes) e definir `python.defaultInterpreterPath` e `python.analysis.extraPaths` no `.vscode/settings.json` apontando para `.venv/lib/python3.14/site-packages`.


---

## 7. Melhorias Futuras do Ambiente (Roadmap Pós-Entrega)

* **Cofre de segredos e rotação automática:** substituir credenciais estáticas em `.env` por integração com cofre de senhas (ex.: HashiCorp Vault, Bitwarden Secrets Manager ou KMS), com injeção em tempo de execução e rotação periódica de API tokens, senhas e PSKs.
* **Identidade centralizada e AAA (RADIUS / TACACS+ / SSO):** migrar acessos administrativos e de automação para autenticação centralizada via TACACS+ (com *command authorization* e *accounting* por operador), RADIUS/802.1X para segmentos de rede e provedor SSO/OIDC (como Keycloak) para a camada web.
* **Criptografia moderna e eliminação de cifras legadas:** atualizar o licenciamento das VMs de laboratório para abandonar `des` e `3des`, padronizando IKEv2 com AES-GCM/SHA-256, grupos DH modernos e validação estrita de certificados TLS (substituindo `verify_ssl=false` por PKI interna).
* **Telemetria, SIEM e sincronização de tempo:** centralizar *syslog*, *audit trails* de API e eventos de *drift* em SIEM (ex.: Wazuh), validar *log forwarding* no PA-VM e padronizar NTP/Chrony em todos os nós para correlação confiável de *commits* e backups.
* **GitOps, CI/CD e Inventário (CMDB/NetBox):** acoplar a suíte `pytest` a pipelines automatizados com *lint*, análise estática de segredos e testes de contrato; alimentar `TunnelSpec` e alvos a partir de inventário (ex.: NetBox) com geração de *pull requests* para *drift* detectado.
* **Resiliência, alta disponibilidade e *rollback* assistido:** adicionar *locks* distribuídos para execuções concorrentes, *circuit breakers* por fabricante, *diff* estruturado de backups `.conf`/`.xml` antes do *commit* e rotinas de *rollback* testadas em laboratório.
* **Observabilidade da aplicação Flask:** incorporar *request IDs*, métricas Prometheus, *healthchecks* por driver e controle de sessão/CSRF/RBAC caso a interface deixe de ser estritamente local.

---

## Referências Relacionadas

* [README Principal](../README.md)
* [Arquitetura de Software — Parte 1 (Cisco RESTCONF)](arquitetura-de-software-parte-1.md)
* [Arquitetura de Software — Parte 2 (VPN IPsec)](arquitetura-de-software-parte-2.md)
* [Evidências — Parte 1](../evidences/parte-1/evidence_guide_part1.md)
* [Evidências — Parte 2](../evidences/parte-2/evidence_guide_part2.md)