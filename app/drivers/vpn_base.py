"""Contrato abstrato e modelos neutros para automação VPN IPsec multi-vendor."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path


class DriverError(RuntimeError):
    """Exceção base para falhas de comunicação, autenticação ou API em drivers."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class VpnCryptoProfile:
    """Baseline criptográfico compartilhado entre FortiGate e Palo Alto."""

    ike_version: int = 2
    encryption: str = "aes256"
    integrity: str = "sha256"
    dh_group: int = 14
    pfs_enabled: bool = True
    phase1_lifetime: int = 28800
    phase2_lifetime: int = 3600


@dataclass(frozen=True)
class TunnelSpec:
    """Fonte única de verdade para criação e validação do túnel IPsec."""

    name: str
    psk: str
    fgt_wan_ip: str
    pa_wan_ip: str
    fgt_local_id: str
    pa_local_id: str
    fgt_protected_subnet: str
    pa_protected_subnet: str
    crypto: VpnCryptoProfile = field(default_factory=VpnCryptoProfile)


@dataclass(frozen=True)
class TunnelStatus:
    """Estado operacional resumido retornado por um firewall."""

    vendor: str
    tunnel_name: str
    ike_sa_up: bool
    ipsec_sa_up: bool
    raw_detail: str = ""


@dataclass(frozen=True)
class DriftItem:
    """Divergência detectada entre estado desejado e configuração atual."""

    vendor: str
    field_name: str
    expected: str
    actual: str


class FirewallVpnDriver(ABC):
    """Interface comum para drivers de firewall (FortiOS e PAN-OS)."""

    vendor_name: str

    @abstractmethod
    def export_backup(self, backup_dir: Path, label: str) -> Path:
        """Exporta backup bruto local da configuração atual."""

    @abstractmethod
    def inspect_vpn_drift(self, spec: TunnelSpec) -> list[DriftItem]:
        """Compara o estado atual do firewall contra TunnelSpec (somente leitura)."""

    @abstractmethod
    def apply_vpn_config(self, spec: TunnelSpec) -> list[str]:
        """Aplica mudanças idempotentes e retorna resumo das ações executadas."""

    @abstractmethod
    def commit_if_needed(self) -> str:
        """Executa commit transacional quando aplicável (ex.: PAN-OS)."""

    @abstractmethod
    def discard_pending_changes(self) -> None:
        """Descarta alterações não efetivadas em caso de falha parcial."""

    @abstractmethod
    def get_tunnel_status(self, spec: TunnelSpec) -> TunnelStatus:
        """Consulta estado operacional das SAs IKEv2 e IPsec."""
