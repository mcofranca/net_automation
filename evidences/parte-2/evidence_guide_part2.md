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

## Checklist de Sanitização

* \[ \] Sem credenciais, *tokens*, *hashes* `psksecret ENC` ou senhas visíveis nas bordas das capturas.
* \[ \] Arquivos locais de vídeo removidos da árvore de trabalho (mantidos fora do `git clone` via `.gitignore`).

---

## Demonstração em Vídeo (GitHub Release)

O vídeo de **2m06s** (`vid_autocure_short.mp4`) demonstrando a indução de *drift* (remoção de *policies* e rotas), a reparação/autocura pela aplicação e a revalidação idempotente é hospedado como *asset* de Release para manter o `git clone` leve:

* **Link do Release / Asset:**
* Download:`https://github.com/mcofranca/net_automation/releases/download/evidences-parte-2/vid_vpn_selfhealing.mp4`
* Youtube: `[https://youtu.be/Tw_hbaO3Ex0](https://youtu.be/forPSiGP6TY)`
* **Roteiro rápido:**
  1. Exclusão de *policies* e rotas para provocar divergência.
  2. Execução de *apply* / *commit* no orquestrador.
  3. Revalidação em `dry-run` confirmando estado `IDEMPOTENTE`.
