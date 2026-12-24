# Arquitetura de Software — Parte 2 (VPN IPsec Site-to-Site)

Este documento descreve a arquitetura de software da **Parte 2** do **Net Automation**, responsável por validar, auditar (*drift check*), gerar *backup*, provisionar de forma idempotente e consultar o status operacional de túneis VPN IPsec IKEv2/PSK entre **FortiGate-VM** (`FortiOS 7.4.9`) e **Palo Alto VM-Series** (`PAN-OS 9.1.0`).

---

## 1. Visão em Camadas

A Parte 2 separa configuração, contratos de domínio, drivers nativos por fabricante, orquestração transacional e camada web:

```text
app/web.py (rotas /vpn e /backups/<filename>)
   │
   ▼
app/vpn_config.py (VpnSettings, FirewallSettings, TunnelSpec via .env)
   │
   ▼
app/vpn_service.py (validate_spec(), VpnOrchestrator)
   │
   ├──► app/drivers/vpn_base.py (FirewallVpnDriver, DriftItem, TunnelStatus, DriverError)
   │
   ├──► app/drivers/fortios.py (FortiOsVpnDriver — REST API JSON)
   │
   └──► app/drivers/panos.py (PanOsVpnDriver — XML API + commit assíncrono)
```

---

## 2. Módulos e Responsabilidades

| Módulo | Responsabilidade Principal |
| :--- | :--- |
| `app/drivers/vpn_base.py` | Define `DriverError`, *dataclasses* imutáveis (`VpnCryptoProfile`, `TunnelSpec`, `TunnelStatus`, `DriftItem`) e o contrato abstrato `FirewallVpnDriver`. |
| `app/vpn_config.py` | Carrega e tipifica variáveis `FGT_*`, `PA_*` e `VPN_*` via `python-dotenv` (`override=False`), montando a especificação única do túnel. |
| `app/drivers/fortios.py` (`FortiOsVpnDriver`) | Comunica-se via REST API JSON (`Authorization: Bearer`), converte CIDR para `ip netmask`, distingue `POST` e `PUT` após leitura, envia `ip-version` como `"4"`, adota `peertype: "any"` sem `peerid` (compatibilidade com FortiOS 7.4.9) e inspeciona zonas, *address objects*, rotas e *firewall policies*. |
| `app/drivers/panos.py` (`PanOsVpnDriver`) | Comunica-se via XML API (`X-PAN-KEY`), aplica *escape* XPath, gerencia perfis IKE/IPsec, `tunnel.1`, gateway, proxy-ID, rotas e *security policies*, executa *commit* assíncrono com *polling* de *job* e suporta `revert config partial`. |
| `app/vpn_service.py` | Concentra `validate_spec(spec)` e `VpnOrchestrator` (*dry-run*, *backups* pré-alteração, ordem transacional, tratamento de falha parcial e consulta de SAs). |
| `app/web.py` e `app/templates/vpn.html` | Expõem a rota `/vpn` para configuração, *dry-run*, *apply/commit*, consulta de status das SAs e listagem/download seguro de backups em `/backups/<filename>`. |

### Validação de Domínio (`validate_spec`)

* Bloqueia configurações inválidas antes de qualquer chamada de rede: nome do túnel, tamanho mínimo de PSK, IPs WAN distintos, CIDR sem bits de host, ausência de sobreposição de sub-redes, IKEv2, grupos DH e *lifetimes*.
* Emite *warnings* não bloqueantes para cifras legadas (`des`, `3des`) e grupos DH `< 14` quando utilizados em laboratório isolado.

---

## 3. Fluxo Transacional e Idempotência

1. **Validação estática:** `validate_spec(spec)` rejeita parâmetros inválidos localmente.
2. **Inspeção de *drift* (somente leitura):** lê o estado atual nos dois equipamentos (validando apenas presença de PSK, nunca comparando segredo em texto claro) e compara Fase 1, Fase 2, rota estática, zonas, objetos e *policies*.
3. **Curto-circuito seguro:** em `dry_run=True` ou quando `drift_before` está vazio, nenhum *backup*, escrita ou *commit* é executado.
4. **Ordem de escrita (`dry_run=False`):**
   * Exporta *backups* pré-alteração (`.conf` do FortiGate e `.xml` do Palo Alto) em `backups/`.
   * Aplica *candidate-config* no Palo Alto.
   * Aplica *running-config* no FortiGate.
   * Executa *commit* assíncrono no Palo Alto com *polling* do *job*.
5. **Falha parcial e autocura:**
   * Falhas no PA-VM antes do *commit* acionam `revert config partial` para o usuário de automação.
   * Se o FortiGate já tiver recebido escrita, o orquestrador sinaliza `partial_failure=True` para auditoria manual a partir dos *backups* em `backups/`.

---

## 4. Objetos Gerenciados e Restrições de Plataforma

* **FortiGate-VM:** `phase1-interface`, `phase2-interface`, rota estática, zona `VPN-IPSEC` (sem `loopback`, referenciada diretamente nas *policies*), *address objects* e *firewall policies* (`logtraffic: all`).
* **Palo Alto VM-Series:** `ike-crypto-profile`, `ipsec-crypto-profile`, `tunnel.1` (VR `default` + zona `VPN-IPSEC`), gateway IKEv2, proxy-ID, rota estática e *security policies* com *log* de início e fim de sessão.

---

## 5. Cobertura de Testes

A suíte offline em `tests/` (`31 passed` no `pytest`) é dividida em três módulos:

* `tests/test_vpn_drivers.py` — payloads, *drift* e regras específicas de FortiOS e PAN-OS.
* `tests/test_vpn_service.py` — validação de `TunnelSpec`, ordem transacional e tratamento de falha parcial no `VpnOrchestrator`.
* `tests/test_vpn_web.py` — rotas `/vpn` e `/backups/<filename>`, incluindo segurança contra *path traversal*.

---

## Referências Relacionadas

* [README Principal](../README.md)
* [Arquitetura do Laboratório](arquitetura_laboratorio.md)
* [Arquitetura de Software — Parte 1 (Cisco RESTCONF)](arquitetura-de-software-parte-1.md)
* [Evidências — Parte 2](../evidences/parte-2/evidence_guide_part2.md)
* [Vídeo Demonstrativo — Autocura (YouTube, 3m16s)](https://www.youtube.com/watch?v=forPSiGP6TY)