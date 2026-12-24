# Evidências — Parte 2 (Orquestração VPN IPsec: FortiGate ↔ Palo Alto)

Este diretório reúne as evidências visuais da **Parte 2** do **Net Automation**, validando o plano de dados (`198.18.1.1/32` ↔ `198.18.2.1/32`), a interface `/vpn`, o estado operacional das SAs (`IKE UP` / `IPSEC UP`), os backups pré-alteração (`.conf` e `.xml`) e a idempotência em `dry-run` via UI e CLI.

---

## Capturas de Tela

| Ordem | Arquivo | Descrição |
| :--- | :--- | :--- |
| 01 | `01-ping_fgt_pa.png` | Ping bidirecional nas CLIs (`loopback.1` / `loopback`) com falha sem `source` (esperado em *route-based* `/32`) e `0% packet loss` com `source`. |
| 02 | `02-ui_configs.png` | Interface `/vpn` com *badges* de IP/porta dos dois *firewalls*, túnel `VPN_FGT_PA_LAB`, PSK oculta e seleção de cifra `des`. |
| 03 | `03-ui_consulta_status_vpn.png` | Cartões de status operacional exibindo `IKE UP` e `IPSEC UP` em `PALOALTO` e `FORTIGATE`. |
| 04 | `04-ui_consulta_bkp.png` | Listagem de backups em `backups/` (`.conf` do FortiOS e `.xml` do PAN-OS). |
| 05 | `05-ui_dry_run_ok.png` | Execução de `dry-run` na UI indicando `IDEMPOTENTE`, `Nenhum drift detectado.` e aviso da cifra legada `des`. |
| 06 | `06-cli_dry_run_ok.png` | Execução direta do `VpnOrchestrator(..., dry_run=True)` no PowerShell retornando `OrchestrationReport` com `drift_before=[]`. |

### Visualização em Sequência

* **Plano de dados (CLI):**

  ![Ping FGT e PA](01-ping_fgt_pa.png)

* **Configuração na UI:**

  ![Configurações VPN](02-ui_configs.png)

* **Status das SAs:**

  ![Status VPN](03-ui_consulta_status_vpn.png)

* **Backups gerados:**

  ![Backups VPN](04-ui_consulta_bkp.png)

* **Dry-run na UI:**

  ![Dry-run UI OK](05-ui_dry_run_ok.png)

* **Dry-run na CLI:**

  ![Dry-run CLI OK](06-cli_dry_run_ok.png)

---

## Demonstração em Vídeo (YouTube e GitHub Release)

O vídeo de **3m16s** (`vid_vpn_selfhealing.mp4`) demonstra a indução manual de *drift* (remoção de *policies* e rotas nos dois *firewalls*), a detecção das divergências, a autocura via orquestrador (`apply` + `commit`) e a revalidação idempotente. Para manter o `git clone` leve, o binário `.mp4` fica fora do repositório:

[![Demonstração de Autocura — VPN IPsec (3m16s)](05-ui_dry_run_ok.png)](https://www.youtube.com/watch?v=forPSiGP6TY)

* **Assistir no YouTube:** <https://www.youtube.com/watch?v=forPSiGP6TY>
* **Download do asset (GitHub Release `evidences-parte-2`):** [vid_vpn_selfhealing.mp4](https://github.com/mcofranca/net_automation/releases/download/evidences-parte-2/vid_vpn_selfhealing.mp4)

### Timestamps

* `00:00` — Estado inicial da UI, backups (`XML`/`CONF`) e conectividade
* `00:32` — *Dry-run* inicial (`IDEMPOTENTE`)
* `00:46` — Indução de *drift* (remoção de *policies* e rotas)
* `01:41` — SAs `IKE DOWN` / `IPSEC DOWN` e *ping* interrompido
* `01:54` — *Dry-run* detectando as divergências
* `02:23` — Retorno do tráfego ICMP após *apply/commit*
* `02:33` — Revalidação pós-correção (`IDEMPOTENTE`)
* `02:55` — Validação final nos *firewalls* (túnel, *policies* e rotas)

---

## Checklist de Sanitização

* \[x\] Sem credenciais, *tokens*, *hashes* `psksecret ENC` ou senhas visíveis nas bordas das capturas.
* \[x\] Arquivos locais de vídeo mantidos fora do `git clone` via `.gitignore`.

---

## Referências Relacionadas

* [README Principal](../../README.md)
* [Arquitetura do Laboratório](../../docs/arquitetura_laboratorio.md)
* [Arquitetura de Software — Parte 2 (VPN IPsec)](../../docs/arquitetura-de-software-parte-2.md)
* [Evidências — Parte 1 (Cisco RESTCONF)](../parte-1/evidence_guide_part1.md)