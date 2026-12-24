# Arquitetura de Software — Parte 1 (Cisco Catalyst 9300 / RESTCONF)

Este documento descreve a arquitetura de software da **Parte 1** do **Net Automation**, responsável por consultar, auditar, persistir e aplicar configurações de *hostname* e VLANs em switches **Cisco Catalyst 9300** (IOS XE) via **RESTCONF (YANG/JSON)**.

---

## 1. Visão em Camadas

A Parte 1 segue separação explícita de responsabilidades entre configuração, abstração de hardware, regras de negócio e apresentação:

```text
app/web.py (rota /)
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

* **`app/config.py`:** carrega e valida variáveis de ambiente da Parte 1 (`SWITCH_HOST`, `SWITCH_PORT`, `SWITCH_USER`, `SWITCH_PASS`, `SWITCH_VERIFY_SSL`, `SWITCH_TIMEOUT`, `BACKUP_DIR`) usando `python-dotenv` (`override=False`).
* **`app/drivers/base.py`:** define o contrato abstrato (`SwitchDriver`) e as estruturas de dados (`VlanConfig` e resultados de leitura/aplicação), desacoplando o serviço de detalhes de protocolo.
* **`app/drivers/restconf.py`:** implementa a comunicação HTTPS com IOS XE sobre RESTCONF (`application/yang-data+json`), encapsulando leitura de *hostname* e VLANs, criação/atualização seletiva, persistência em NVRAM e tratamento de erros HTTP/TLS.
* **`app/service.py`:** concentra as regras de domínio:
  * Normalização opcional de nomes de VLAN para ASCII (ex.: `VLAN_SEGURANÇA` → `VLAN_SEGURANCA`).
  * Cálculo de *drift* comparando estado desejado vs. estado operacional.
  * Execução idempotente (aplica apenas o que divergir).
  * Geração de backups locais em `backups/` com *timestamp* (`<HOSTNAME>_<YYYYMMDD_HHMMSS>.json`).
* **`app/web.py` e `app/templates/index.html`:** expõem a rota `/` com abas de navegação para `/vpn` e fluxos de aplicar, validar, consultar e gerar backup.

---

## 3. Fluxos Principais

### 3.1 Aplicação, Persistência e Validação

1. Recebe *hostname* desejado, lista de VLANs e flags (`save_nvram`, `create_backup`, `normalize_ascii`).
2. Lê o estado atual via `SwitchDriver` e identifica divergências.
3. Aplica apenas os itens ausentes ou alterados via RESTCONF.
4. Persiste na NVRAM (quando habilitado) e exporta backup JSON local.
5. Reconsulta o estado operacional para confirmar convergência.

### 3.2 Auditoria de *Drift* (Somente Leitura)

1. Lê *hostname* e VLANs atuais no switch.
2. Compara com o estado informado na UI/serviço sem mutar o equipamento.
3. Retorna alertas/divergências para exibição imediata.

---

## 4. Segurança e Boas Práticas

* **Credenciais:** nunca são embutidas em código ou *templates*; vêm do `.env`.
* **Backups:** arquivos brutos em `backups/*.json` ficam fora do Git (podem conter *hashes* `secret 9`); apenas cópias sanitizadas (`*_sanitized.json`) são versionadas.
* **Compatibilidade IOS XE:** a normalização ASCII evita rejeições de caracteres acentuados em nomes de VLAN.