# Arquitetura e Notas Técnicas — Parte 1

Documentação detalhada da automação do switch **Cisco Catalyst 9300** (`IOS XE`, **Cisco DevNet Sandbox**) via **RESTCONF (YANG/JSON)** com frontend web local (**Flask**).

---

## 1. Arquitetura em Camadas e Interação

O projeto separa interface, regras de negócio, configuração e comunicação com o equipamento para evitar um script monolítico. Nenhuma camada inferior importa uma camada superior; o `app/web.py` atua como raiz de composição (**injeção de dependência**), instanciando `SwitchSettings`, `RestconfDriver` e `AutomationService`.

```text
  Navegador (HTML/CSS/JS)
  app/templates/index.html
            │  HTTP GET / POST (127.0.0.1:5000)
            ▼
       app/web.py  ───────────────────────────┐
      ┌─────┴──────────┐                      │
      ▼                ▼                      ▼
app/config.py    app/service.py      app/drivers/restconf.py
  (lê .env)     (orquestra regras,    (implementa HTTP/YANG
                 backup e alertas)     com requests.Session)
                       │                      │
                       │ (usa o contrato)     │ (herda e implementa)
                       └──────────┬───────────┘
                                  ▼
                         app/drivers/base.py
                        (SwitchDriver + VlanConfig)
                                  │
                     ┌────────────┴────────────┐
                     │ (em tempo de execução)  │
                     ▼                         ▼
             app/drivers/restconf.py     Catalyst 9300
                (RESTCONF/443)           (IOS XE)
```

---

## 2. Responsabilidade de Cada Arquivo `.py`

| Arquivo | Camada | Papel principal | Principais símbolos |
| :--- | :--- | :--- | :--- |
| `app/__init__.py` | Empacotamento | Define `app` como pacote Python (permite `python -m app.web`). | *(vazio)* |
| `app/drivers/__init__.py` | Empacotamento | Define `app.drivers` como subpacote Python. | *(vazio)* |
| `app/config.py` | Configuração | Carrega `.env`, valida variáveis obrigatórias (`SWITCH_HOST`, `SWITCH_USER`, `SWITCH_PASS`), aplica *defaults* e cria `backups/` se não existir. | `SwitchSettings`, `load_settings()` |
| `app/drivers/base.py` | Contrato (*interface*) | Define o que qualquer driver de switch deve oferecer, sem acoplar ao protocolo (RESTCONF, SSH, etc.). | `VlanConfig`, `SwitchDriver` |
| `app/drivers/restconf.py` | Driver (*southbound*) | Implementa `SwitchDriver` via HTTPS/RESTCONF (`application/yang-data+json`), gerenciando `requests.Session`, *timeouts*, *context manager* (`with`) e tradução de erros HTTP/YANG. | `RestconfError`, `_extract_error_detail()`, `RestconfDriver` |
| `app/service.py` | Orquestração e Regras | Validação de entrada, escrita idempotente, salvamento em NVRAM, backup com *timestamp* e comparação *estado desejado vs. estado real*, sem depender do Flask nem de URLs HTTP. | `InputValidationError`, `ValidationIssue`, `ValidationReport`, `AutomationResult`, `validate_inputs()`, `AutomationService` |
| `app/web.py` | Apresentação (*northbound*) | Recebe formulários, instancia configuração/driver/serviço, renderiza `index.html` e expõe download seguro de backups (protegido contra *path traversal*). | `index()`, `download_backup()`, `_list_backups()`, `_parse_vlan_form()`, `_to_vlan_configs()`, `_get_settings_safe()` |

---

## 3. Fluxo Ponta a Ponta — "Aplicar, Salvar e Validar"

1. **Entrada (`index.html` → `app/web.py`):** o navegador envia `POST /` com `action=apply`, `hostname`, listas `vlan_id`/`vlan_name` e os checkboxes (`save_nvram`, `create_backup`, `normalize_ascii`).
2. **Configuração (`app/web.py` → `app/config.py`):** `load_settings()` lê IP, porta, credenciais, política TLS, timeout e diretório `backups/` do `.env`.
3. **Conversão (`app/web.py`):** `_parse_vlan_form()` e `_to_vlan_configs()` descartam linhas vazias, validam IDs inteiros e geram objetos `VlanConfig`.
4. **Montagem da pilha (`app/web.py`):** abre `with RestconfDriver(settings) as driver:` (que fecha a `requests.Session` via `__exit__`) e injeta o driver em `AutomationService(driver, settings.backup_dir)`.
5. **Execução orquestrada (`app/service.py` → `RestconfDriver`):**
   - `validate_inputs()`: valida hostname, faixa de VLAN (`2–4094`, exceto `1002–1005`), duplicidades, espaços e limite de 32 caracteres; normaliza acentos para ASCII se habilitado.
   - **Pré-leitura:** executa `get_hostname()` e `get_vlans()`.
   - **Escrita idempotente:** só envia `PUT` via `set_hostname()` ou `upsert_vlan()` quando o recurso está ausente ou com nome divergente.
   - **NVRAM:** se marcado, executa `save_config()` (`POST /restconf/operations/cisco-ia:save-config`).
   - **Backup:** se marcado, `create_backup()` coleta `get_running_config()` e grava `backups/<HOSTNAME>_<YYYYMMDD_HHMMSS>.json`.
   - **Pós-validação:** `validate_state()` relê o switch, classifica divergências/ausências como `error` e VLANs extras existentes como `warning`, devolvendo um `AutomationResult` com o `ValidationReport`.
6. **Resposta (`app/web.py` → `index.html`):** renderiza o relatório, alertas e lista atualizada de backups.

Nos demais botões o fluxo é reduzido: **Consultar Estado Atual** executa `inspect_state()`; **Validar Estado (sem alterar)** executa `validate_inputs()` + `validate_state()` sem escrita; **Gerar Backup Agora** executa apenas `create_backup()`.

---

## 4. Endpoints RESTCONF Utilizados

| Operação | Método e Endpoint | Finalidade |
| :--- | :--- | :--- |
| Ler hostname | `GET /restconf/data/Cisco-IOS-XE-native:native/hostname` | Pré-checagem e validação |
| Alterar hostname | `PUT /restconf/data/Cisco-IOS-XE-native:native/hostname` | Aplicação idempotente |
| Ler VLAN individual | `GET /restconf/data/Cisco-IOS-XE-vlan-oper:vlans/vlan=<ID>` | Consulta pontual (`404` = ausente) |
| Ler todas as VLANs | `GET /restconf/data/Cisco-IOS-XE-vlan-oper:vlans` | Validação operacional completa |
| Criar/atualizar VLAN | `PUT /restconf/data/Cisco-IOS-XE-native:native/vlan/Cisco-IOS-XE-vlan:vlan-list=<ID>` | Criação ou renomeação idempotente |
| Salvar na NVRAM | `POST /restconf/operations/cisco-ia:save-config` | Equivalente a `write memory` |
| Backup completo | `GET /restconf/data/Cisco-IOS-XE-native:native` | Exportação estruturada em JSON |

---

## 5. Decisões e Notas Técnicas (Catalyst 9300 / DevNet Sandbox)

- **Ambiente real em vez de emulador:** em vez de Packet Tracer ou GNS3 com *screen scraping* SSH, a automação foi validada em um **Cisco Catalyst 9300 (`c9300-24u`, IOS XE `26.2`)** no Cisco DevNet Sandbox usando API estruturada RESTCONF sobre HTTPS/443.
- **Leitura operacional do contêiner pai:** consultar `/Cisco-IOS-XE-vlan-oper:vlans/vlan` diretamente sem chave retornou `invalid-value: too many instances: 23`. A leitura do contêiner pai `/Cisco-IOS-XE-vlan-oper:vlans` retornou todas as 23 VLANs iniciais em uma única requisição JSON e evitou falsos negativos de VTP v1 `Server` ou chaves `name` omitidas no modelo `native` (como ocorreu na VLAN `100`).
- **Escrita idempotente:** o `PUT` individual em `Cisco-IOS-XE-vlan:vlan-list=<ID>` permite criar a VLAN `50` e renomear as VLANs `10` e `20` sem conflitos em execuções repetidas.
- **Compatibilidade ASCII (`VLAN_SEGURANÇA`):** como nomes de VLAN no IOS XE seguem restrição ASCII, o app alerta caracteres não ASCII e oferece normalização opcional (`VLAN_SEGURANÇA` → `VLAN_SEGURANCA`).
- **Proteção do plano de gerência:** nenhuma rotina altera a interface de gerência (`GigabitEthernet0/0`), regras `aaa`, usuários locais nem executa `reload`. VLANs adicionais pré-existentes no switch são preservadas e sinalizadas como `[ALERTA]` não destrutivo.
- **Validação independente na CLI:** confirmada via SSH (`SWITCH_AUTOMATIZADO# show vlan brief`) e persistência na NVRAM (`show startup-config | include hostname` retornando `hostname SWITCH_AUTOMATIZADO`).
- **Comportamento esperado em execução local:** o aviso do servidor de desenvolvimento Werkzeug e o `GET /favicon.ico 404` no console do Flask são esperados em laboratório local (`127.0.0.1:5000`).

---

## 6. Política de Segurança e Backups

- **Credenciais fora do Git:** IP, usuário e senha ficam apenas no `.env` local (ignorado no `.gitignore`). O repositório versiona somente `.env.example`.
- **Backups brutos vs. sanitizados:** a resposta de `/Cisco-IOS-XE-native:native` contém *hashes* `secret 9` dos usuários locais. Por isso, `.gitignore` bloqueia `backups/*.json` e abre exceção apenas para `!backups/*_sanitized.json`, gerado com campos sensíveis mascarados como `[REDACTED]` e auditado sem *hashes* residuais (`$1$`, `$5$`, `$6$`, `$8$`, `$9$`).
- **Evidências limpas:** nenhuma captura em `evidences/` exibe senhas, tokens ou *hashes* de usuários.

---

## 7. Onde Alterar e Evoluções Futuras

| Mudança desejada | Arquivo(s) |
| :--- | :--- |
| Layout, campos ou botões da interface | `app/templates/index.html` (e `action` em `app/web.py`) |
| Regras de validação, alertas ou nome do backup | `app/service.py` |
| Endpoints RESTCONF, cabeçalhos, *timeout* ou erros HTTP | `app/drivers/restconf.py` |
| IP, porta, senha ou pasta de backup | `.env` |

Evoluções previstas (fora do escopo mínimo atual):
- Generalizar `RestconfError` em uma exceção `DriverError` dentro de `app/drivers/base.py` (removendo a única referência direta ao driver em `app/service.py`).
- Adicionar drivers baseados em **SSH/Netmiko** ou **NETCONF (`ncclient`)** autenticando via **chave SSH + SSH Agent**.
- Suporte a inventário YAML com múltiplos switches (e execução paralela com isolamento de falhas), removendo senhas estáticas em `.env`.