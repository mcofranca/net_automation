# Net Automation (`net_automation`)

Aplicação Python com interface web local (**Flask**) para automação, auditoria de *drift* e validação de infraestrutura de rede e segurança multi-vendor:

* **Parte 1 — Switch Cisco Catalyst 9300 (IOS XE):** configuração e validação de hostname e VLANs via **RESTCONF (YANG/JSON)**, com persistência em NVRAM, backup local e alertas de divergência (`/`).
* **Parte 2 — VPN IPsec Site-to-Site (FortiGate-VM ↔ Palo Alto VM-Series):** orquestração simétrica e idempotente de túnel IKEv2/PSK *route-based*, zonas, *address objects*, rotas estáticas e *security/firewall policies* via REST API e XML API (`/vpn`).

> **Documentação detalhada:**
> * Parte 1: [`docs/arquitetura_parte1.md`](docs/arquitetura_parte1.md)
> * Parte 2: [`docs/parte2_vpn_ipsec_plan.md`](docs/parte2_vpn_ipsec_plan.md)

---

## Estrutura do Projeto

```text
net_automation/
├── app/
│   ├── config.py             # Carrega parâmetros da Parte 1 (.env)
│   ├── vpn_config.py         # Carrega parâmetros e TunnelSpec da Parte 2 (.env)
│   ├── drivers/
│   │   ├── base.py           # Contrato abstrato da Parte 1 (SwitchDriver / VlanConfig)
│   │   ├── restconf.py       # Comunicação HTTPS/RESTCONF com Cisco IOS XE
│   │   ├── vpn_base.py       # Contrato abstrato da Parte 2 (FirewallVpnDriver / TunnelSpec)
│   │   ├── fortios.py        # Driver REST API do FortiGate-VM (FortiOS 7.4.9)
│   │   └── panos.py          # Driver XML API do Palo Alto VM-Series (PAN-OS 9.1+)
│   ├── service.py            # Validação, idempotência, backup e drift check (Parte 1)
│   ├── vpn_service.py        # validate_spec() e VpnOrchestrator (Parte 2)
│   ├── web.py                # Rotas Flask: /, /vpn e /backups/<filename>
│   └── templates/
│       ├── index.html        # Interface web da Parte 1
│       └── vpn.html          # Interface web da Parte 2
├── backups/                  # Backups locais (.json, .xml e .conf)
├── docs/
│   ├── arquitetura_parte1.md
│   └── parte2_vpn_ipsec_plan.md
├── evidences/                # Capturas, logs e GIF de demonstração
├── tests/
│   ├── test_vpn_service.py   # Validação de TunnelSpec e orquestração (11 testes)
│   ├── test_vpn_drivers.py   # Payloads e drift de policies FGT/PA (8 testes)
│   └── test_vpn_web.py       # Rotas /vpn, / e
