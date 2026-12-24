# Arquitetura de Software — Parte 1 (Cisco Catalyst 9300 / RESTCONF)

Este documento descreve a arquitetura de software da **Parte 1** do **Net Automation**, responsável por consultar, auditar, persistir e aplicar configurações de *hostname* e VLANs em switches **Cisco Catalyst 9300** (IOS XE) via **RESTCONF (YANG/JSON)**.

---

## 1. Visão em Camadas

A Parte 1 segue separação explícita de responsabilidades entre configuração, abstração de hardware, regras de negócio e apresentação:

```text
app/web.py (rotas / e /backups/<filename>)
   │
   ▼
app/config.py (SwitchSettings via .env)
   │
   ▼
app/service.py (validação, drift check, idempotência, backup)
   │
   ▼
app/drivers/base.py (SwitchDriver, VlanConfig)
   │
   ▼
app/drivers/restconf.py (HTTPS / RESTCONF YANG-JSON)
```

---

## 2. Módulos e Responsabilidades

| Módulo | Responsabilidade Principal |
| :--- | :--- |
| `app/config.py` | Carrega e valida variáveis de ambiente da Parte 1 (`SWITCH_HOST`, `SWITCH_PORT`, `SWITCH_USER`, `SWITCH_PASS`, `SWITCH_VERIFY_SSL`, `SWITCH_TIMEOUT`, `BACKUP_DIR`) via `python-dotenv` (`override=False`). |
| `app/drivers/base.py` | Define o contrato abstrato (`SwitchDriver`) e as estruturas de dados (`VlanConfig` e resultados de leitura/aplicação), desacoplando o serviço de detalhes de protocolo. |
| `app/drivers/restconf.py` | Implementa a comunicação HTTPS com IOS XE sobre RESTCONF (`application/yang-data+json`), encapsulando leitura de *hostname* e VLANs, criação/atualização seletiva, persistência em NVRAM e tratamento de erros HTTP/TLS. |
| `app/service.py` | Concentra as regras de domínio: normalização ASCII opcional, cálculo de *drift*, execução idempotente e geração de backups locais em JSON com *timestamp*. |
| `app/web.py` e `app/templates/index.html` | Expõem a rota `/` (com abas de navegação para `/vpn`), os fluxos de aplicar, validar, consultar e gerar backup, além da rota `/backups/<filename>` para download seguro. |

### Regras de Domínio (`app/service.py`)

* **Normalização ASCII opcional:** evita rejeições de caracteres acentuados em nomes de VLAN no IOS XE (ex.: `VLAN_SEGURANÇA` → `VLAN_SEGURANCA`).
* **Cálculo de *drift*:** compara o estado desejado com o estado operacional coletado via RESTCONF.
* **Execução idempotente:** aplica apenas o que divergir, evitando mutações desnecessárias no dispositivo.
* **Backup local:** exporta arquivos em `backups/` com *timestamp* (`<HOSTNAME>_<YYYYMMDD_HHMMSS>.json`).

---

## 3. Fluxos Principais

### 3.1 Aplicação, Persistência e Validação

1. Recebe *hostname* desejado, lista de VLANs e flags (`save_nvram`, `create_backup`, `normalize_ascii`).
2. Lê o estado atual via `SwitchDriver` e identifica divergências.
3. Aplica apenas os itens ausentes ou alterados via RESTCONF.
4. Persiste na NVRAM (quando habilitado) e exporta o backup JSON local.
5. Reconsulta o estado operacional para confirmar convergência e exibir alertas, se houver.

### 3.2 Auditoria de *Drift* (Somente Leitura)

1. Lê *hostname* e VLANs atuais no switch.
2. Compara com o estado informado na UI/serviço sem mutar o equipamento.
3. Retorna alertas/divergências para exibição imediata.

---

## 4. Segurança e Boas Práticas

* **Credenciais:** nunca são embutidas em código ou *templates*; vêm exclusivamente do `.env` (mantido fora do versionamento).
* **Backups e downloads:** arquivos brutos em `backups/*.json` ficam fora do Git (podem conter *hashes* `secret 9`); apenas cópias sanitizadas (`*_sanitized.json`) são versionadas. O endpoint `/backups/<filename>` valida extensões permitidas e bloqueia *path traversal*.
* **Compatibilidade IOS XE:** a normalização ASCII evita rejeições de caracteres acentuados em nomes de VLAN.

---

## Referências Relacionadas

* [README Principal](../README.md)
* [Arquitetura do Laboratório](arquitetura_laboratorio.md)
* [Arquitetura de Software — Parte 2 (VPN IPsec)](arquitetura-de-software-parte-2.md)
* [Evidências — Parte 1](../evidences/parte-1/evidence_guide_part1.md)