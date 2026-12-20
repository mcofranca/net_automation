from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class VlanConfig:
    vlan_id: int
    name: str


class SwitchDriver(ABC):
    """Contrato abstrato para drivers de automação do switch."""

    @abstractmethod
    def get_hostname(self) -> str:
        """Retorna o hostname atual configurado no equipamento."""

    @abstractmethod
    def set_hostname(self, hostname: str) -> None:
        """Altera o hostname do equipamento."""

    @abstractmethod
    def get_vlan(self, vlan_id: int) -> VlanConfig | None:
        """Consulta uma VLAN específica; retorna None se inexistente."""

    @abstractmethod
    def get_vlans(self, vlan_ids: Iterable[int] | None = None) -> dict[int, VlanConfig]:
        """Retorna as VLANs consultadas indexadas por ID."""

    @abstractmethod
    def upsert_vlan(self, vlan: VlanConfig) -> None:
        """Cria ou atualiza de forma idempotente uma VLAN."""

    @abstractmethod
    def save_config(self) -> None:
        """Persiste a configuração em execução na NVRAM."""

    @abstractmethod
    def get_running_config(self) -> tuple[str, str]:
        """Retorna (conteudo_backup, extensao) da configuração em execução."""
