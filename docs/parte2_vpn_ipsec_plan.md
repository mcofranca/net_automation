# Parte 2 — Automação de VPN IPsec Site-to-Site (FortiGate-VM ↔ Palo Alto VM-Series)

* **Branch:** `feat/parte2-vpn-ipsec`
* **Data da revisão:** 24/12/2026
* **Status:** **Concluído e validado em laboratório** (túnel IKEv2/PSK ativo, ping bidirecional com `0% packet loss`, *policies* e zonas automatizadas com autocura, interface web em `/vpn`, idempotência confirmada e `31 passed` no `pytest`).

---

## 1. Objetivo e Escopo

Provisionar, auditar e validar, de forma idempotente e simétrica via APIs nativas, um túnel VPN IPsec IKEv2 (*route-based*) entre um FortiGate-VM (REST API) e um Palo Alto VM-Series (XML API), com gerenciamento centralizado pela interface web Flask (`/` e `/vpn`).

**Incluído no escopo:**

* Perfis criptográficos de Fase 1 e Fase 2 (`ike-crypto-profile` / `ipsec-crypto-profile` no PA-VM; `phase1-interface` / `phase2-interface` no FortiGate).
* Interface de túnel lógica (`tunnel.1` unnumbered no PA-VM) e vínculos ao `virtual-router` (`default`) e à zona (`VPN-IPSEC`).
* Gateway IKEv2 com PSK, identificadores FQDN e Proxy ID simétrico.
* Rotas estáticas para as sub-redes protegidas (`/32` em *loopback*) de cada ponta.
* Zonas, *address objects* e *security/firewall policies* bidirecionais (com registro de log nas regras).
* Inspeção prévia de *drift* (somente leitura) cobrindo Fase 1, Fase 2, rota estática, zonas, objetos e *policies*.
* Backup pré-alteração (`.conf` e `.xml`), *commit* assíncrono no PA-VM, descarte parcial em erro e consulta operacional de SAs.
* Interface web Flask (`/vpn`) com `dry-run`, aplicação real, consulta isolada de SAs, alertas de cifra legada/falha parcial e download seguro de backups.

**Fora do escopo:**

* Provisionamento do underlay físico/lógico (`ethernet1/1` no PA-VM e `port1` no FortiGate), assumido como pré-requisito existente.

---

## 2. Topologia e Parâmetros do Laboratório

| Atributo | Palo Alto VM-Series (`paloalto`) | FortiGate-VM (`fortigate`) |
| :--- | :--- | :--- |
| **Versão / Modelo** | PAN-OS `9.1.0` (VM-Series) | FortiOS `v7.4.9` (build `2829`), `VM64-KVM` / `FGVMK6` |
| **Licenciamento** | VM-Series (lab) | `FGVMEV` / `vm_eval` (`is_payg: False`, `valid: True`) |
| **IP de gerência** | `172.17.1.8` (`443`) | `172.17.1.3` (`443`) |
| **IP WAN do túnel** | `172.17.1.99` (`ethernet1/1`) | `172.17.1.3
