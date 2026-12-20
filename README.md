# Net Automation (`net_automation`)

Aplicação Python com interface web local (**Flask**) para configurar e validar hostname e VLANs em switch **Cisco Catalyst 9300** (IOS XE) no **Cisco DevNet Sandbox** via **RESTCONF (YANG/JSON)** — com salvamento em NVRAM, backup local com *timestamp* e alertas de divergência.

> **Documentação detalhada:** arquitetura em camadas, interação entre os módulos, endpoints RESTCONF, notas técnicas do Catalyst 9300 e política de segurança estão em [`docs/arquitetura_parte1.md`](docs/arquitetura_parte1.md). *(A Parte 2 — plano de automação VPN IPSec FortiGate ↔ Palo Alto — será adicionada em `docs/`.)*

---

## Estrutura do Projeto

```text
net_automation/
├── app/
│   ├── config.py           # Carrega parâmetros e credenciais do .env
│   ├── drivers/
│   │   ├── base.py         # Contrato abstrato (SwitchDriver / VlanConfig)
│   │   └── restconf.py     # Comunicação HTTPS/RESTCONF com Cisco IOS XE
│   ├── service.py          # Validação, idempotência, backup e drift check
│   ├── web.py              # Rotas Flask (127.0.0.1:5000)
│   └── templates/
│       └── index.html      # Interface web local
├── backups/                # Backups locais (<HOSTNAME>_<YYYYMMDD_HHMMSS>.json)
├── docs/                   # Documentação técnica e Parte 2
├── evidences/              # Prints e GIF de demonstração
├── .env.example            # Modelo de variáveis (sem senhas)
├── .gitignore              # Ignora .venv/, .env e backups brutos
└── requirements.txt        # Dependências Python
```

---

## Instalação e Configuração

Requer **Python 3.10+** e acesso HTTPS (`443`) a um switch Cisco IOS XE com `restconf` e `ip http secure-server` habilitados.

```bash
git clone [https://github.com/mcofranca/net_automation.git](https://github.com/mcofranca/net_automation.git)
cd net_automation
python3 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip && pip install -r requirements.txt
cp .env.example .env
```

Edite o arquivo `.env` com os dados do seu switch (**nunca** versione `.env`):

```ini
SWITCH_HOST=10.10.20.181
SWITCH_PORT=443
SWITCH_USER=developer
SWITCH_PASS=SUA_SENHA_AQUI
SWITCH_VERIFY_SSL=false
SWITCH_TIMEOUT=15
BACKUP_DIR=backups
```

---

## Como Usar

Inicie o servidor Flask como módulo Python e acesse **`http://127.0.0.1:5000`**:

```bash
. .venv/bin/activate
python -m app.web
```

Na interface web você define o **hostname** (`SWITCH_AUTOMATIZADO`), gerencia a lista dinâmica de **VLANs** (`10`, `20`, `50` pré-carregadas) e escolhe uma das quatro ações:

| Ação / Botão | O que faz |
| :--- | :--- |
| **Aplicar, Salvar e Validar** | Cria/atualiza apenas o que divergir (idempotente), salva na NVRAM, gera backup local e valida o estado final. |
| **Validar Estado (sem alterar)** | Compara estado desejado vs. estado real no switch e exibe erros/alertas sem modificar o equipamento. |
| **Consultar Estado Atual** | Lista o hostname e todas as VLANs operacionais atuais do Catalyst 9300. |
| **Gerar Backup Agora** | Exporta imediatamente a configuração atual para `backups/<HOSTNAME>_<YYYYMMDD_HHMMSS>.json`. |

Opções marcáveis: **Salvar configuração na NVRAM**, **Gerar backup local após aplicar** e **Normalizar acentos para ASCII** (converte `VLAN_SEGURANÇA` → `VLAN_SEGURANCA` para compatibilidade com IOS XE).

> **Segurança de backups:** arquivos brutos em `backups/*.json` ficam fora do Git por conterem *hashes* `secret 9`; apenas cópias sanitizadas (`*_sanitized.json`, com `[REDACTED]`) são versionadas. Detalhes em [`docs/arquitetura_parte1.md`](docs/arquitetura_parte1.md).

---

## Evidências

### Demonstração completa (alteração via RESTCONF, log em tempo real no SSH e validação)
![Demonstração de alteração, log RESTCONF no SSH e validação](evidences/parte-1/vid_alteracao.gif)

### Estado inicial e backup manual (`cat9300`)
![Estado inicial do switch](evidences/parte-1/01_estado_inicial.png)

### Validação com alerta de divergência (teste controlado)
![Alerta de divergência antes da aplicação](evidences/parte-1/02_validacao_divergencia.png)

### Aplicação, NVRAM, backup e validação OK
![Aplicação e validação OK](evidences/parte-1/03_aplicacao_validacao_ok.png)

### Confirmação na CLI (`SWITCH_AUTOMATIZADO# show vlan brief`)
![Saída de show vlan brief](evidences/parte-1/04_cli_switch_vlan_brief.png)

*Backup sanitizado versionado:* `backups/SWITCH_AUTOMATIZADO_20261220_155627_sanitized.json` (backups brutos mantidos apenas localmente).
