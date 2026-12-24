# Evidências — Parte 1 (Automação de Switch Cisco via RESTCONF)

Este diretório reúne as evidências visuais da **Parte 1** do **Net Automation**, cobrindo a leitura do estado inicial, detecção de divergência (*drift*), aplicação idempotente, conferência na CLI do switch e demonstração em GIF.

---

## Capturas de Tela

| Ordem | Arquivo | Descrição |
| :--- | :--- | :--- |
| 01 | `01_estado_inicial.png` | Estado inicial coletado via RESTCONF antes da automação. |
| 02 | `02_validacao_divergencia.png` | Validação apontando divergência entre o estado desejado e o dispositivo. |
| 03 | `03_aplicacao_validacao_ok.png` | Aplicação da configuração e revalidação concluída com sucesso. |
| 04 | `04_cli_switch_vlan_brief.png` | Conferência operacional na CLI do switch (`show vlan brief` / equivalente). |

### Visualização em Sequência

* **Estado inicial:**

  ![Estado inicial](01_estado_inicial.png)

* **Validação de divergência:**

  ![Validação de divergência](02_validacao_divergencia.png)

* **Aplicação e validação OK:**

  ![Aplicação e validação OK](03_aplicacao_validacao_ok.png)

* **Conferência CLI:**

  ![Conferência CLI](04_cli_switch_vlan_brief.png)

---

## Demonstração em GIF

* **Arquivo:** `vid_alteracao.gif`

  ![Demonstração de alteração](vid_alteracao.gif)

---

## Checklist de Sanitização

* \[x\] Sem credenciais, *tokens*, *hashes* ou senhas visíveis nas bordas das capturas.
* \[x\] Arquivos referenciados conferem com os nomes reais em `evidences/parte-1/`.

---

## Referências Relacionadas

* [README Principal](../../README.md)
* [Arquitetura do Laboratório](../../docs/arquitetura_laboratorio.md)
* [Arquitetura de Software — Parte 1 (Cisco RESTCONF)](../../docs/arquitetura-de-software-parte-1.md)
* [Evidências — Parte 2 (VPN IPsec)](../parte-2/evidence_guide_part2.md)