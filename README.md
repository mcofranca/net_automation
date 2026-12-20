# Net Automation (`net_automation`)

Projeto de automação de rede desenvolvido em Python e versionado com Git para o desafio de Networking/DevOps.

- **Parte 1 (Concluída):** Automação de switch **Cisco Catalyst 9300** via **RESTCONF (YANG/JSON)** com frontend web local (**Flask**), configuração idempotente de hostname e VLANs, persistência em NVRAM, backup local com *timestamp* e validação de conformidade com alertas de divergência.
- **Parte 2 (Planejada):** Especificação técnica e documentação da automação de VPN IPSec entre FortiGate e Palo Alto (`docs/`).

---

## 1. Arquitetura e Estrutura do Projeto

O projeto utiliza **arquitetura em camadas** para separar interface do usuário, regras de negócio, configuração e comunicação com o equipamento — evitando um script monolítico difícil de manter ou estender.

```text
net_automation/
├── app/
│   ├── __init__.py             # Define `app` como pacote Python
│   ├── config.py               # Leitura e validação de variáveis do `.env`
│   ├── drivers/
│   │   ├── __init__.py         # Define `app.drivers` como subpacote Python
│   │   ├── base.py             # Contrato abstrato (`SwitchDriver` e `VlanConfig`)
│   │   └── restconf.py         # Driver Cisco IOS XE via RESTCONF (`requests`)
│   ├── service.py              # Regras de negócio, idempotência, backup e validação
│   ├── web.py                  # Servidor Flask e rotas da interface web
│   └── templates/
│       └── index.html          # Interface HTML/CSS/JS local
├── backups/                    # Backups locais (`<HOSTNAME>_<YYYYMMDD_HHMMSS>.json`)
├── docs/                       # Documentação da Parte 2
├── evidences/                  # Capturas de tela do frontend, alertas e CLI
├── .env.example                # Modelo de variáveis de ambiente (sem credenciais)
├── .gitignore                  # Bloqueia `.venv/`, `.env`, caches e backups brutos
├── requirements.txt            # Dependências Python fixadas
└── README.md
```

### Responsabilidade de cada arquivo `.py`

| Arquivo | Camada | Papel principal | Principais símbolos |
| :--- | :--- | :--- | :--- |
| `app/__init__.py` | Empacotamento | Permite importar `app` como pacote e executar `python -m app.web`. | *(vazio)* |
| `app/drivers/__init__.py` | Empacotamento | Permite importar `app.drivers` como subpacote. | *(vazio)* |
| `app/config.py` | Configuração | Carrega `.env`, valida variáveis obrigatórias (`SWITCH_HOST`, `SWITCH_USER`, `SWITCH_PASS`), aplica *defaults* e garante a existência da pasta `backups/`. | `SwitchSettings`, `load_settings()` |
| `app/drivers/base.py` | Contrato (*interface*) | Define **o que** qualquer driver de switch deve oferecer, sem acoplar ao protocolo de transporte (RESTCONF, SSH, etc.). | `VlanConfig`, `SwitchDriver` |
| `app/drivers/restconf.py` | Driver (*southbound*) | Implementa `SwitchDriver` via HTTPS/RESTCONF (`application/yang-data+json`), gerenciando `requests.Session`, *timeouts*, *context manager* (`with`) e tradução de erros HTTP/YANG. | `RestconfError`, `_extract_error_detail()`, `RestconfDriver` |
| `app/service.py` | Orquestração e Regras | Concentra validação de entrada, escrita idempotente, persistência em NVRAM, geração de backup com *timestamp* e comparação *estado desejado vs. estado real*, sem depender do Flask nem de URLs HTTP. | `InputValidationError`, `ValidationIssue`, `ValidationReport`, `AutomationResult`, `validate_inputs()`, `AutomationService` |
| `app/web.py` | Apresentação (*northbound*) | Atua como raiz de composição: lê formulários do navegador, instância `SwitchSettings` + `RestconfDriver` + `AutomationService`, renderiza `index.html` e expõe download seguro de backups (com proteção contra *path traversal*). | `index()`, `download_backup()`, `_list_backups()`, `_parse_vlan_form()`, `_to_vlan_configs()`, `_get_settings_safe()` |

---

## 2. Como os Módulos Interagem

Nenhuma camada inferior importa uma camada superior. O `app/web.py` atua como "maestro", criando as dependências e injetando o `driver` dentro do `AutomationService` (**injeção de dependência**):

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

### Fluxo ponta a ponta — ação "Aplicar, Salvar e Validar"

1. **Entrada (`index.html` → `app/web.py`):** o navegador envia `POST /` com `action=apply`, `hostname`, listas `vlan_id`/`vlan_name` e os checkboxes (`save_nvram`, `create_backup`, `normalize_ascii`).
2. **Configuração (`app/web.py` → `app/config.py`):** `load_settings()` carrega IP, porta, credenciais, política TLS, timeout e diretório `backups/` do arquivo `.env`.
3. **Conversão de dados (`app/web.py`):** `_parse_vlan_form()` e `_to_vlan_configs()` descartam linhas vazias, validam IDs inteiros e constroem objetos `VlanConfig`.
4. **Montagem da pilha (`app/web.py`):** abre `with RestconfDriver(settings) as driver:` (que encerra a `requests.Session` automaticamente ao final via `__exit__`) e injeta o driver em `AutomationService(driver, settings.backup_dir)`.
5. **Execução orquestrada (`app/service.py` → `RestconfDriver`):**
   - `validate_inputs()`: valida sintaxe do hostname, faixa de VLAN (`2–4094`, exceto `1002–1005`), duplicidades, espaços e limite de 32 caracteres; aplica normalização ASCII se o checkbox estiver marcado.
   - **Pré-leitura:** consulta `get_hostname()` e `get_vlans()`.
   - **Escrita idempotente:** só envia `PUT` via `set_hostname()` ou `upsert_vlan()` se o item estiver ausente ou com nome divergente.
   - **Persistência:** se habilitado, aciona `save_config()` (`POST /restconf/operations/cisco-ia:save-config`).
   - **Backup:** se habilitado, `create_backup()` coleta `get_running_config()` e grava `backups/<HOSTNAME>_<YYYYMMDD_HHMMSS>.json`.
   - **Pós-validação:** `validate_state()` relê o switch, classifica divergências/ausências como `error` e VLANs extras existentes no equipamento como `warning`, devolvendo um `AutomationResult` com o `ValidationReport`.
6. **Resposta (`app/web.py` → `index.html`):** o Flask renderiza o resultado, alertas de divergência e a lista atualizada de backups.

Nas demais ações da tela, o fluxo é mais curto: **Consultar Estado Atual** executa apenas `inspect_state()`; **Validar Estado (sem alterar)** executa `validate_inputs()` + `validate_state()` sem nenhuma chamada de escrita; **Gerar Backup Agora** executa apenas `create_backup()`.

### Onde alterar ao evoluir o código

- **Layout, campos ou botões:** `app/templates/index.html` (e o roteamento de `action` em `app/web.py`, se criar nova ação).
- **Regras de validação, alertas ou nome do backup:** `app/service.py`.
- **Endpoints RESTCONF, cabeçalhos, *timeout* ou tratamento de erro HTTP:** `app/drivers/restconf.py`.
- **Troca ou adição de protocolo (ex.: SSH/Netmiko em EVE-NG):** novo driver em `app/drivers/` herdando de `SwitchDriver` (recomenda-se também mover `RestconfError` para uma exceção genérica `DriverError` em `base.py`, eliminando a única referência direta atual em `app/service.py`).
- **IP, porta, senha ou diretório de backup:** apenas o arquivo `.env`.

---

## 3. Requisitos e Instalação

- Python 3.10 ou superior
- Switch Cisco IOS XE acessível via HTTPS (porta `443`) com `ip http secure-server` e `restconf` habilitados

```bash
git clone [https://github.com/mcofranca/net_automation.git](https://github.com/mcofranca/net_automation.git)
cd net_automation
python3 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### Configuração de variáveis de ambiente

Copie `.env.example` para `.env` e preencha com os dados do seu ambiente (**nunca** versione `.env`):

```bash
cp .env.example .env
```

| Variável | Descrição | Exemplo |
| :--- | :--- | :--- |
| `SWITCH_HOST` | Endereço IP ou FQDN do switch | `10.10.20.181` |
| `SWITCH_PORT` | Porta HTTPS do serviço RESTCONF | `443` |
| `SWITCH_USER` | Usuário administrativo (privilégio 15) | `developer` |
| `SWITCH_PASS` | Senha do usuário | *(preencher apenas no `.env`)* |
| `SWITCH_VERIFY_SSL` | Validação de certificado TLS | `false` *(laboratório com cert autoassinado)* |
| `SWITCH_TIMEOUT` | Timeout padrão das requisições (segundos) | `15` |
| `BACKUP_DIR` | Diretório local de saída dos backups | `backups` |

---

## 4. Como Executar e Utilizar o Frontend

Ative o ambiente virtual e inicie o servidor Flask como **módulo Python** (utilize a notação com ponto `app.web`, e não `app/web.py`):

```bash
. .venv/bin/activate
python -m app.web
```

Acesse **`http://127.0.0.1:5000`** no navegador (a aplicação escuta exclusivamente em *loopback* local por segurança).

### Controles da interface

1. **Hostname do Switch:** pré-preenchido com `SWITCH_AUTOMATIZADO`.
2. **Tabela dinâmica de VLANs:** pré-preenchida com VLAN `10` (`VLAN_DADOS`), VLAN `20` (`VLAN_VOZ`) e VLAN `50` (`VLAN_SEGURANÇA`), com botões para adicionar e remover linhas.
3. **Opções:**
   - **Salvar configuração na NVRAM:** executa `cisco-ia:save-config` após aplicar.
   - **Gerar backup local após aplicar:** salva `backups/<HOSTNAME>_<YYYYMMDD_HHMMSS>.json`.
   - **Normalizar acentos para ASCII:** converte caracteres não ASCII (ex.: `VLAN_SEGURANÇA` → `VLAN_SEGURANCA`) antes de enviar ao IOS XE.
4. **Ações disponíveis:**
   - **Aplicar, Salvar e Validar:** fluxo completo idempotente + NVRAM + backup + validação.
   - **Validar Estado (sem alterar):** compara estado desejado vs. real e sinaliza divergências sem modificar o equipamento.
   - **Consultar Estado Atual:** exibe hostname e tabela de VLANs operacionais do switch.
   - **Gerar Backup Agora:** coleta e salva imediatamente o arquivo local em `backups/`.

---

## 5. Endpoints RESTCONF e Notas Técnicas

| Operação | Método e Endpoint | Finalidade |
| :--- | :--- | :--- |
| Ler hostname | `GET /restconf/data/Cisco-IOS-XE-native:native/hostname` | Pré-checagem e validação |
| Alterar hostname | `PUT /restconf/data/Cisco-IOS-XE-native:native/hostname` | Aplicação idempotente |
| Ler VLAN individual | `GET /restconf/data/Cisco-IOS-XE-vlan-oper:vlans/vlan=<ID>` | Consulta pontual (`404` = ausente) |
| Ler todas as VLANs | `GET /restconf/data/Cisco-IOS-XE-vlan-oper:vlans` | Validação operacional completa |
| Criar/atualizar VLAN | `PUT /restconf/data/Cisco-IOS-XE-native:native/vlan/Cisco-IOS-XE-vlan:vlan-list=<ID>` | Criação ou renomeação idempotente |
| Salvar na NVRAM | `POST /restconf/operations/cisco-ia:save-config` | Equivalente a `write memory` |
| Backup completo | `GET /restconf/data/Cisco-IOS-XE-native:native` | Exportação estruturada em JSON |

Notas relevantes da execução no **Cisco Catalyst 9300 (DevNet Sandbox)**:

- **Ambiente utilizado:** embora o enunciado preveja simulação em Packet Tracer ou GNS3, a Parte 1 foi validada contra um **switch físico Catalyst 9300** no Cisco DevNet Sandbox utilizando **RESTCONF (HTTPS/443)** em vez de automação por *screen scraping* SSH.
- **Contorno ao limite de instâncias operacionais:** listar diretamente `/Cisco-IOS-XE-vlan-oper:vlans/vlan` retornou `invalid-value: too many instances: 23`; a leitura do contêiner pai `/Cisco-IOS-XE-vlan-oper:vlans` retornou todas as 23 VLANs em uma única requisição JSON, evitando também falsos negativos decorrentes de VTP v1 em modo `Server` ou chaves `name` omitidas no modelo `native` (como na VLAN `100`).
- **Acentuação em nomes de VLAN (`VLAN_SEGURANÇA`):** como nomes de VLAN no IOS XE seguem compatibilidade ASCII, a aplicação alerta sobre caracteres não ASCII e oferece normalização opcional (`VLAN_SEGURANÇA` → `VLAN_SEGURANCA`).
- **Proteção do plano de gerência:** nenhuma rotina altera `GigabitEthernet0/0`, diretivas `aaa`, usuários locais ou executa `reload`. VLANs pré-existentes não declaradas no formulário são preservadas e reportadas como `[ALERTA]` não destrutivo.
- **Política de backups e segredos:** o backup bruto retornado por `/native` contém *hashes* `secret 9` dos usuários locais e é ignorado no `.gitignore` (`backups/*.json`). Para publicação no repositório, utiliza-se apenas cópia sanitizada (`*_sanitized.json`, com segredos substituídos por `[REDACTED]`).
- **Aviso de servidor de desenvolvimento:** o aviso do Werkzeug exibido ao iniciar `python -m app.web` é esperado em execução local de laboratório (`127.0.0.1:5000`), assim como o `GET /favicon.ico 404` do navegador.
- **Evoluções futuras:** generalizar `RestconfError` em `DriverError` (`base.py`), adicionar driver `SSH/Netmiko` para switches L2 em EVE-NG/GNS3 e suportar inventário com múltiplos switches.

---

## 6. Evidências e Backups (Parte 1)

### Estado inicial e backup manual
![Estado inicial do switch e backup manual](evidences/01_estado_inicial.png)

### Validação prévia com alertas de divergência (teste controlado)
![Alerta de divergência antes da aplicação](evidences/02_validacao_divergencia.png)

### Aplicação, salvamento na NVRAM, backup e validação OK
![Resultado após aplicar, salvar e validar](evidences/03_aplicacao_validacao_ok.png)

### Confirmação independente na CLI (`SWITCH_AUTOMATIZADO# show vlan brief`)
![Saída de show vlan brief confirmando hostname e VLANs](evidences/04_cli_switch_vlan_brief.png)

### Backups
- **Backups locais (ignorados no Git por conterem *hashes* `secret 9`):** `backups/cat9300_20261220_155531.json` e `backups/SWITCH_AUTOMATIZADO_20261220_155627.json`.
- **Cópia sanitizada para revisão pública:** `backups/SWITCH_AUTOMATIZADO_20261220_155627_sanitized.json`.
