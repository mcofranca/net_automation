# Net Automation

Aplicação Python com interface web local (**Flask**) para automação, auditoria de *drift* e validação de infraestrutura de rede e segurança multi-vendor.

Projeto desenvolvido como desafio técnico de **DevOps & Network**, dividido em duas entregas complementares: automação de **Switch Cisco Catalyst 9300 via RESTCONF** e orquestração de **VPN IPsec *route-based* entre FortiGate e Palo Alto Networks**.

---

## Funções da Aplicação

* **Switch Cisco Catalyst 9300 (`/` — RESTCONF / YANG-JSON):** consulta o estado operacional, aplica alterações de *hostname* e VLANs de forma idempotente, persiste na NVRAM, gera backups locais em `.json`, valida divergências e exibe alertas (com opção de normalização ASCII).
* **VPN IPsec FortiGate ↔ Palo Alto (`/vpn` — REST API e XML API):** executa *dry-run* (checagem de *drift*), aplica configurações de túnel IKEv2/PSK *route-based*, zonas, *address objects*, rotas estáticas e *security/firewall policies* com *commit* no PAN-OS e descarte da *candidate config* em caso de falha parcial, além de consultar o status operacional de IKE SA e IPsec SA e emitir alerta não bloqueante para cifras legadas (ex.: `des`).
* **Gestão de Backups (`/backups/<filename>`):** permite baixar backups locais (`.json`, `.xml` e `.conf`) gerados antes das alterações, com validação de extensão e proteção contra *path traversal*.

---

## Mapa de Documentação e Evidências

| Área | Arquivo / Link | Conteúdo |
| :--- | :--- | :--- |
| Arquitetura do Lab | [`docs/arquitetura_laboratorio.md`](docs/arquitetura_laboratorio.md) | Topologia, endereçamento e isolamento do ambiente de laboratório. |
| Parte 1 — Arquitetura | [`docs/arquitetura-de-software-parte-1.md`](docs/arquitetura-de-software-parte-1.md) | Desenho da solução para o switch Cisco via RESTCONF. |
| Parte 2 — Arquitetura | [`docs/arquitetura-de-software-parte-2.md`](docs/arquitetura-de-software-parte-2.md) | Desenho do orquestrador VPN IPsec (FortiGate ↔ Palo Alto). |
| Parte 1 — Evidências | [`evidences/parte-1/evidence_guide_part1.md`](evidences/parte-1/evidence_guide_part1.md) | Capturas de tela e GIF da automação no switch Cisco. |
| Parte 2 — Evidências | [`evidences/parte-2/evidence_guide_part2.md`](evidences/parte-2/evidence_guide_part2.md) | Capturas de tela de conectividade, UI, backups, *dry-run* e link da Release. |
| Vídeo (Demo Parte 2) | [YouTube (3m16s)](https://www.youtube.com/watch?v=forPSiGP6TY) | Indução de *drift*, detecção, *apply/commit* e revalidação idempotente. |

> **Higiene do repositório:** vídeos pesados (`.mp4`) ficam fora do `git clone` via `.gitignore` e são disponibilizados via **YouTube** e **GitHub Release** (`evidences-parte-2`).

---

## Estrutura do Repositório

```text
net_automation/
├── app/
│   ├── drivers/
│   │   ├── __init__.py
│   │   ├── base.py          # Interface base dos drivers
│   │   ├── fortios.py       # Driver FortiGate (REST API)
│   │   ├── panos.py         # Driver Palo Alto (XML API)
│   │   ├── restconf.py      # Driver Cisco Catalyst 9300 (RESTCONF)
│   │   └── vpn_base.py      # Interface base para drivers VPN
│   ├── templates/
│   │   ├── index.html       # UI Parte 1 (Switch Cisco)
│   │   └── vpn.html         # UI Parte 2 (VPN IPsec)
│   ├── __init__.py
│   ├── config.py            # Configurações da Parte 1
│   ├── service.py           # Lógica/orquestração Parte 1
│   ├── vpn_config.py        # Configurações da Parte 2
│   ├── vpn_service.py       # Orquestrador VPN IPsec (Parte 2)
│   └── web.py               # Entrypoint Flask (rotas /, /vpn e /backups)
├── backups/                 # Backups locais pré-alteração (.json, .conf, .xml)
├── docs/
│   ├── arquitetura_laboratorio.md
│   ├── arquitetura-de-software-parte-1.md
│   └── arquitetura-de-software-parte-2.md
├── evidences/
│   ├── parte-1/             # 01–04 .png, vid_alteracao.gif e evidence_guide_part1.md
│   └── parte-2/             # 01–06 .png e evidence_guide_part2.md
├── tests/
│   ├── test_vpn_drivers.py
│   ├── test_vpn_service.py
│   └── test_vpn_web.py
├── .env.example             # Modelo de variáveis de ambiente
├── requirements.txt         # Dependências de execução
└── requirements-dev.txt     # Dependências de desenvolvimento e testes
```

---

## Instalação e Execução

**Pré-requisitos:** **Python 3.10+** e conectividade HTTPS (`443`) com os dispositivos configurados.

### Linux / macOS

```bash
git clone https://github.com/mcofranca/net_automation.git
cd net_automation
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements-dev.txt
cp .env.example .env
```

### Windows (PowerShell)

```powershell
git clone https://github.com/mcofranca/net_automation.git
cd net_automation
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements-dev.txt
Copy-Item .env.example .env
```

> *Dica:* se quiser instalar apenas o necessário para rodar a aplicação (sem `pytest`/ferramentas de dev), use `pip install -r requirements.txt`.

### Configuração e Inicialização

1. Edite o arquivo `.env` com os endereços, portas e credenciais do seu laboratório (o `.env` está no `.gitignore` e não deve ser versionado).

2. Inicie a aplicação localmente:

   ```bash
   python -m app.web
   ```

3. Acesse no navegador:

   * Switch Cisco (Parte 1): `http://127.0.0.1:5000/`
   * VPN IPsec (Parte 2): `http://127.0.0.1:5000/vpn`

---

## Testes Automatizados

Para executar a suíte de testes unitários e de validação:

```bash
pytest
```

---

## Notas de Segurança e Laboratório

* As faixas de benchmark **RFC 2544** (`198.18.0.0/15`), o uso opcional da cifra legada **`des`** (que dispara alerta automático na UI) e políticas amplas em laboratório são restritos ao ambiente isolado de testes.
* Em produção, utilize cifras modernas (ex.: **AES-256 / GCM**), políticas de menor privilégio (App-ID / portas específicas) e gerenciamento seguro de segredos (*vault* / variáveis protegidas).