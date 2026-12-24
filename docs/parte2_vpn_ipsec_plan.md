# Parte 2 — Automação de VPN IPsec Site-to-Site (FortiGate-VM ↔ Palo Alto VM-Series)

* **Branch:** `feat/parte2-vpn-ipsec`
* **Data da revisão:** 23/12/2026
* **Status:** **Bloqueado para negociação IKEv2 fim a fim** por incompatibilidade estrutural de cifras entre a licença `vm_eval` do FortiGate-VM (`FGVMEV`) e o conjunto mínimo aceito pelo PAN-OS 11.0. Drivers, orquestrador, suíte unitária, `dry-run`, backups e rollback transacional estão implementados e validados.

---

## 1. Objetivo e Escopo

Provisionar e validar, de forma idempotente e simétrica via APIs nativas, um túnel VPN IPsec IKEv2 (*route-based*) entre um FortiGate-VM (REST API) e um Palo Alto VM-Series (XML API) interligados pela bridge isolada `vmbr3` no Proxmox.

**Incluído no escopo dos drivers:**

* Perfis criptográficos de Fase 1 e Fase 2 (`ike-crypto-profile` / `ipsec-crypto-profile` no PA-VM; `phase1-interface` / `phase2-interface` no FortiGate).
* Interface de túnel lógica (`tunnel.1` unnumbered no PA-VM) e vínculos ao `virtual-router` (`default`) e à zona (`VPN-IPSEC`).
* Gateway IKEv2 com PSK, IDs FQDN e Proxy ID simétrico.
* Rotas estáticas para as sub-redes protegidas de cada ponta.
* Inspeção prévia de *drift* (somente leitura), backup pré-alteração, *commit* assíncrono no PA-VM, descarte parcial em erro e consulta operacional de SAs.

**Fora do escopo atual:**

* Provisionamento do underlay (`ethernet1/1` / objeto `net1` no PA-VM e `port2` no FortiGate), assumido como pré-requisito existente.
* Políticas de firewall / segurança (plano de dados) para tráfego entre `10.200.1.0/24` e `10.200.2.0/24`.

---

## 2. Topologia e Parâmetros do Laboratório

| Atributo | Palo Alto VM-Series (`paloalto`) | FortiGate-VM (`fortigate`) |
| :--- | :--- | :--- |
| **Versão / Modelo** | PAN-OS 11.0 | FortiOS `v7.4.9` (build `2829`), `VM64-KVM` / `FGVMK6` |
| **Licenciamento** | VM-Series (lab) | `FGVMEV` / `vm_eval` (`is_payg: False`, `valid: True`) |
| **IP de gerência** | `172.17.1.6` (alterado de `172.17.1.106`) | `172.17.1.3` |
| **API / Autenticação** | XML API (`/api/`) via `X-PAN-KEY` (`POST ?type=keygen`, usuário `devtest`) | REST API via `Authorization: Bearer` (`FGT_API_TOKEN`) |
| **Interface underlay (`vmbr3`)** | `ethernet1/1` (objeto `net1`: `10.250.0.1/30`) | `port2` (`10.250.0.2 255.255.255.252`) |
| **Sub-rede protegida** | `10.200.2.0/24` | `10.200.1.0/24` |
| **IKE Local ID** | `pa-ipsec.lab` (`fqdn`) | `fgt-ipsec.lab` (`fqdn`) |
| **Nome do túnel** | `VPN_FGT_PA_LAB` | `VPN_FGT_PA_LAB` (14 chars; limite FortiOS: 15) |

### Baseline Criptográfico (`.env`)

| Parâmetro | Valor planejado (baseline) | Contingência testada |
| :--- | :--- | :--- |
| **Protocolo** | IKEv2 (`ike_version=2`) | IKEv2 (`ike_version=2`) |
| **Criptografia (`VPN_ENCRYPTION`)** | `aes256` | `des` |
| **Integridade (`VPN_INTEGRITY`)** | `sha256` | `sha256` |
| **Grupo DH / PFS** | `14` (`pfs_enabled=true`) | `14` (`pfs_enabled=true`) |
| **Lifetime Fase 1 / Fase 2** | `28800 s` / `3600 s` | `28800 s` / `3600 s` |
| **PSK (`VPN_PSK`)** | 32 caracteres alfanuméricos (somente no `.env`) | 32 caracteres alfanuméricos (somente no `.env`) |

---

## 3. Arquitetura da Automação e Fluxo Transacional

### Módulos da Parte 2

* `app/drivers/vpn_base.py`: exceção `DriverError`, *dataclasses* imutáveis (`VpnCryptoProfile`, `TunnelSpec`, `TunnelStatus`, `DriftItem`) e contrato abstrato `FirewallVpnDriver`.
* `app/vpn_config.py`: carregamento e tipagem das variáveis `FGT_*`, `PA_*` e `VPN_*` via `python-dotenv` (`override=False`).
* `app/drivers/panos.py`: `PanOsVpnDriver` (XML API pura com `X-PAN-KEY`, *escape* XPath, omissão de `<local-address>/<ip>` para compatibilidade com objeto `net1`, *commit* assíncrono com *polling* de job e `revert config partial` por usuário).
* `app/drivers/fortios.py`: `FortiOsVpnDriver` (REST API JSON, conversão CIDR → `ip netmask`, distinção entre `POST` e `PUT` após leitura, `ip-version` tipado como string `"4"`, *no-op* em `commit_if_needed`/`discard_pending_changes`).
* `app/vpn_service.py`: `validate_spec()` e `VpnOrchestrator`.
* `tests/test_vpn_service.py`: 11 testes unitários validando regras de `TunnelSpec`, `dry-run`, ordem de escrita, idempotência e falha parcial.

### Objetos Gerenciados por Equipamento

* **Palo Alto PA-VM:** `ike-VPN_FGT_PA_LAB`, `ipsec-VPN_FGT_PA_LAB`, `tunnel.1` (VR `default` + zona `VPN-IPSEC`), `gw-VPN_FGT_PA_LAB`, `VPN_FGT_PA_LAB` (proxy-id `pid-VPN_FGT_PA_LAB`) e rota `rt-VPN_FGT_PA_LAB` (`10.200.1.0/24` → `tunnel.1`).
* **FortiGate-VM:** `phase1-interface` `VPN_FGT_PA_LAB`, `phase2-interface` `VPN_FGT_PA_LAB-p2` e rota estática `10.200.2.0 255.255.255.0` → `VPN_FGT_PA_LAB`.

### Estratégia de Idempotência e Consistência entre Fabricantes

1. `validate_spec(spec)` bloqueia nomes inválidos, PSK `< 24` caracteres, IPs WAN iguais, CIDR com bits de host, sub-redes sobrepostas, IKEv1, grupos DH não suportados e *lifetimes* `< 300 s`. Cifras legadas (`des`, `3des`) e DH `< 14` emitem apenas *warning* não bloqueante.
2. `inspect_vpn_drift(spec)` lê o estado atual nos dois firewalls **sem comparar PSK cifrada/hasheada em texto claro** (valida apenas presença), preservando idempotência estrita.
3. Em `dry_run=True`, ou quando não há *drift*, nenhum backup, escrita ou *commit* é executado.
4. Havendo *drift* com `dry_run=False`: exporta backups pré-alteração → aplica *candidate-config* no PA-VM → aplica *running-config* no FortiGate → executa *commit* no PA-VM.
5. Falhas na etapa do PA-VM antes do *commit* acionam `revert config partial` apenas para o usuário `devtest`. Se a etapa do FortiGate já tiver sido tentada, o orquestrador sinaliza `partial_failure=True` para validação manual a partir do backup salvo em `backups/`.

---

## 4. Diagnóstico da Incompatibilidade de Cifras

### Matriz Comparativa de Cifras Permitidas

| Equipamento / Licença | Algoritmos de Criptografia — Fase 1 (IKEv2) | Algoritmos de Criptografia — Fase 2 (IPsec) | Resultado |
| :--- | :--- | :--- | :--- |
| **FortiGate-VM** (`FGVMEV` / `vm_eval`, `is_payg: False`) | Apenas `des` (`des-md5`, `des-sha1`, `des-sha256`, `des-sha384`, `des-sha512`) | Apenas `null` ou `des` (`null-md5`…`null-sha512`, `des-null`, `des-md5`…`des-sha512`) | Bloqueia `aes*` e `3des` por restrição da licença de avaliação |
| **Palo Alto PA-VM** (PAN-OS 11.0) | `3des`, `aes-128-cbc`, `aes-128-gcm`, `aes-192-cbc`, `aes-256-cbc`, `aes-256-gcm` | *(Consulta CLI pendente; negociação já impedida na Fase 1)* | Rejeita `des` (`code=12`) |

**Conclusão técnica:** a interseção de cifras de Fase 1 entre as duas VMs é **vazia**. O máximo permitido pela licença `vm_eval` do FortiGate é `des`, e o mínimo permitido pelo PAN-OS 11.0 é `3des`.

### Evidências Coletadas

1. **Licença do FortiGate-VM (`GET /api/v2/monitor/license/status`):**
   ```python
   {'type': 'platform', 'valid': True, 'is_payg': False, 'status': 'vm_eval',
    'license_model': 1, 'license_platform_name': 'FGVMEV', 'closed_network': True,
    'cpu_used': 1, 'cpu_max': 1, 'mem_used': 2089811968, 'mem_max': 2147483648,
    'license_source': 'forticare'}
   ```
2. **Schema REST do FortiGate (`?action=schema`):**
   * `phase1-interface.proposal`: `['des-md5', 'des-sha1', 'des-sha256', 'des-sha384', 'des-sha512']`
   * `phase1-interface.ip-version`: `type=option`, `options=['4', '6']`
   * `phase1-interface.dhgrp`: inclui `'14'` (até `'32'`)
   * `phase2-interface.proposal`: `['null-md5', 'null-sha1', 'null-sha256', 'null-sha384', 'null-sha512', 'des-null', 'des-md5', 'des-sha1', 'des-sha256', 'des-sha384', 'des-sha512']`
   * *Nota:* `sha256`, `sha384`, `sha512` e `DH Group 14` estão liberados na licença `vm_eval`. Rebaixar o hash para `md5` é desnecessário e não contorna a incompatibilidade.
3. **Rejeição na XML API do PA-VM (`apply_vpn_config` com `VPN_ENCRYPTION=des`):**
   ```text
   ERROR: PAN-OS XML API retornou erro (code=12): ike-VPN_FGT_PA_LAB -> encryption 'des' is not an allowed keyword | ike-VPN_FGT_PA_LAB -> encryption is invalid
   ```
4. **Confirmação na CLI do PA-VM (`172.17.1.6`):**
   ```text
   admin@PA-VM# set network ike crypto-profiles ike-crypto-profiles teste-ciphers encryption
     3des          NIST rating 112-bit strength
     aes-128-cbc   NIST rating 128-bit strength
     aes-128-gcm   NIST rating 128-bit strength AES GCM 16
     aes-192-cbc   NIST rating 192-bit strength
     aes-256-cbc   NIST rating 256-bit strength
     aes-256-gcm   NIST rating 256-bit strength AES GCM 16
   ```

---

## 5. Histórico de Execuções e Validações

| Etapa / Execução | Ambiente / Parâmetros | Resultado |
| :--- | :--- | :--- |
| **Testes unitários (`unittest`)** | Linux (`python3`) e Windows (`.venv`, Python `3.14.8`) | `Ran 11 tests` — `OK` (`0.004s` no Linux; `0.006s` no Windows) |
| **Validação de underlay** | APIs reais de PA-VM e FortiGate | `net1` = `10.250.0.1/30` (`vmbr3`) e `port2` = `10.250.0.2 255.255.255.252` confirmados |
| **Execução `dry_run=True`** | `aes256` / `sha256` / `DH 14` | `ERROR: None`, `WARNINGS: []`, `DRIFT COUNT: 11` (8 itens PA-VM + 3 itens FortiGate) |
| **Escrita real — Tentativa 1** (`20261223T145736Z` / `145737Z`) | `aes256` / `sha256` / `DH 14`, `"ip-version": 4` | Backups gerados; 8 ações aplicadas na *candidate-config* do PA-VM; `POST` em `phase1-interface` retornou `HTTP 500`, `error: -61`, `cli_error: []`, `revision_changed: false`. Descarte parcial executado no PA-VM; `PARTIAL_FAILURE: True` sinalizado pelo orquestrador por precaução (sem alteração efetiva no FortiGate) |
| **Ajuste de tipo no driver** | `app/drivers/fortios.py:310` | `"ip-version"` alterado de `4` (int) para `"4"` (string), conforme schema REST da build `v7.4.9` |
| **Escrita real — Tentativa 2** (`20261223T151307Z` / `151308Z`) | `VPN_ENCRYPTION=des`, `sha256`, `DH 14` | Backups gerados (`backups/paloalto_pre_change_20261223T151307Z.xml` e `backups/fortigate_pre_change_20261223T151308Z.conf`); warning `"Cifra legada 'des' detetada: restringir exclusivamente a rede interna isolada."`; escrita interrompida na *candidate-config* do PA-VM (`code=12`); `PARTIAL_FAILURE: False` e `COMMIT` vazio (FortiGate intacto) |

---

## 6. Limitações Conhecidas e Higiene Operacional

* **`.env.example` defasado:** ainda referencia `FGT_HOST=172.17.1.110`, `PA_HOST=172.17.1.111`, `VPN_FGT_WAN_IP=198.51.100.1` e `VPN_PA_WAN_IP=198.51.100.2`. Deve ser alinhado aos IPs reais (`172.17.1.3`, `172.17.1.6`, `10.250.0.2`, `10.250.0.1`).
* **Superfície da `port2` no FortiGate:** atualmente configurada com `allowaccess: ping https ssh`. Em ambiente produtivo ou fora da bridge isolada `vmbr3`, manter apenas `ping`.
* **Host key SSH legada no PA-VM:** a gerência SSH de `172.17.1.6` oferece apenas `ssh-rsa`. Nos clientes OpenSSH modernos (Windows/Linux), restringir `HostKeyAlgorithms +ssh-rsa` e `PubkeyAuthentication no` exclusivamente ao bloco `Host 172.17.1.6` em `~/.ssh/config`.
* **Cobertura de escrita real no FortiGate:** como a Tentativa 1 falhou por licença/`ip-version` e a Tentativa 2 abortou antes no PA-VM, o fluxo completo `POST` → `PUT` → idempotência de `FortiOsVpnDriver` ainda precisa ser exercitado contra o equipamento real (seja após licenciamento AES ou com *peer* temporário compatível com `des`).
* **Higiene de credenciais e OneDrive:** rotacionar `FGT_API_TOKEN`, `PA_PASS` e `VPN_PSK` expostos durante sessões de depuração e avaliar manter o `.env` fora de pastas sincronizadas em nuvem corporativa.

---

## 7. Caminhos para Desbloqueio e Próximos Passos

1. **Opção A — Fechar o túnel diretamente entre PA-VM e FortiGate-VM (recomendada):**
   * Substituir a licença `vm_eval` do FortiGate-VM por licença com suporte a AES.
   * Confirmar `aes256-sha256` em `GET /api/v2/cmdb/vpn.ipsec/phase1-interface?action=schema`.
   * Remover `VPN_ENCRYPTION=des` do `.env` (retornando ao baseline `aes256` / `sha256` / `DH 14`).
   * Executar `VpnOrchestrator.run(env.tunnel, dry_run=False)` e repetir uma segunda execução imediata para comprovar idempotência (`backups={}`, `commit_result=""`, `actions={}`).
2. **Opção B — Validar apenas escrita/idempotência do `FortiOsVpnDriver` em `vm_eval`:**
   * Subir temporariamente um *peer* isolado na `vmbr3` com suporte a `des`/`sha256`/`DH 14` (ex.: VM Debian com `strongSwan`) para validar `POST`/`PUT`/rota estática e `inspect_vpn_drift()` vazio no FortiGate.
3. **Evidência complementar opcional no PA-VM (sem commit):**
   ```text
   configure
   set network ike crypto-profiles ipsec-crypto-profiles teste-ipsec esp encryption ?
   exit
   ```
4. **Atualizações de repositório antes do merge:** alinhar `.env.example`, garantir que `.env` e `backups/` não sejam versionados (`git status -s`) e manter os 11 testes unitários verdes.
