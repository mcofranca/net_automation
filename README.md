# Net Automation

Aplicação Python com interface web local (**Flask**) para automação, auditoria de *drift* e validação de infraestrutura de rede e segurança multi-vendor.

## Funções da Aplicação

* **Switch Cisco Catalyst 9300 (`/` — RESTCONF / YANG-JSON):** consulta o estado operacional, aplica alterações de *hostname* e VLANs de forma idempotente, persiste na NVRAM, gera backups locais em JSON e valida divergências (com opção de normalização ASCII).
* **VPN IPsec FortiGate ↔ Palo Alto (`/vpn` — REST API e XML API):** executa *dry-run* (checagem de *drift*), aplica configurações de túnel IKEv2/PSK *route-based*, zonas, *address objects*, rotas estáticas e *security/firewall policies* com *commit* e descarte parcial em falha, além de consultar o status de IKE SA e IPsec SA.
* **Gestão de Backups (`/backups/<filename>`):** permite baixar backups locais (`.json`, `.xml` e `.conf`) com validação de extensão e bloqueio de *path traversal*.

## Instalação e Execução

Pré-requisitos: **Python 3.10+** e acesso HTTPS (`443`) aos dispositivos configurados.

```bash
git clone [https://github.com/mcofranca/net_automation.git](https://github.com/mcofranca/net_automation.git)
cd net_automation
python3 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install -r requirements-dev.txt
cp .env.example .env
