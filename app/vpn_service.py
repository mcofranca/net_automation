"""Orquestrador simétrico multi-vendor para túneis VPN IPsec."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

from app.drivers.vpn_base import (
    DriftItem,
    DriverError,
    FirewallVpnDriver,
    TunnelSpec,
    TunnelStatus,
    parse_tunnel_interfaces,
)

_TUNNEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
_MIN_PSK_LENGTH = 24
_SUPPORTED_DH_GROUPS = {2, 5, 14, 15, 16, 19, 20, 21}
_RECOMMENDED_TUNNEL_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("169.254.0.0/16"),
)


@dataclass
class OrchestrationReport:
    """Relatório consolidado de execução do orquestrador VPN."""

    tunnel_name: str
    dry_run: bool
    backups: dict[str, str] = field(default_factory=dict)
    drift_before: list[DriftItem] = field(default_factory=list)
    actions: dict[str, list[str]] = field(default_factory=dict)
    commit_result: str = ""
    statuses: dict[str, TunnelStatus] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    partial_failure: bool = False
    error: str | None = None


def validate_spec(spec: TunnelSpec) -> list[str]:
    """Valida parâmetros da VPN antes de contactar os firewalls.

    Devolve lista de avisos não bloqueantes (ex.: contingência de laboratório).
    """
    warnings: list[str] = []

    if not _TUNNEL_NAME_RE.match(spec.name):
        raise ValueError(
            "Nome do túnel inválido: use apenas letras, números, '_' ou '-' (máx. 63 caracteres)."
        )

    if len(spec.psk.strip()) < _MIN_PSK_LENGTH:
        raise ValueError(
            f"PSK insuficiente: mínimo exigido de {_MIN_PSK_LENGTH} caracteres."
        )

    try:
        fgt_wan = ipaddress.IPv4Address(spec.fgt_wan_ip.strip())
        pa_wan = ipaddress.IPv4Address(spec.pa_wan_ip.strip())
    except (ipaddress.AddressValueError, ValueError) as exc:
        raise ValueError(f"Endereço WAN IPv4 inválido: {exc}") from exc

    if fgt_wan == pa_wan:
        raise ValueError("Os endereços WAN de FortiGate e Palo Alto não podem ser iguais.")

    try:
        fgt_net = ipaddress.IPv4Network(spec.fgt_protected_subnet, strict=True)
        pa_net = ipaddress.IPv4Network(spec.pa_protected_subnet, strict=True)
    except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as exc:
        raise ValueError(
            f"Sub-rede protegida IPv4 inválida (use CIDR sem bits de host): {exc}"
        ) from exc

    if fgt_net.overlaps(pa_net):
        raise ValueError(
            f"Sobreposição entre sub-redes protegidas: {fgt_net} e {pa_net}."
        )

    tunnel_ifaces = parse_tunnel_interfaces(spec)
    if tunnel_ifaces is not None:
        fgt_tun, pa_tun = tunnel_ifaces

        if fgt_tun.network != pa_tun.network:
            raise ValueError(
                f"Os IPs de túnel devem pertencer à mesma sub-rede: "
                f"{fgt_tun.network} vs. {pa_tun.network}."
            )
        if fgt_tun.ip == pa_tun.ip:
            raise ValueError(
                "Os endereços IP das interfaces de túnel de FortiGate e Palo Alto "
                "não podem ser iguais."
            )
        if fgt_tun.network.prefixlen < 31:
            for label, iface in (("FortiGate", fgt_tun), ("Palo Alto", pa_tun)):
                if iface.ip in (
                    iface.network.network_address,
                    iface.network.broadcast_address,
                ):
                    raise ValueError(
                        f"IP de túnel inválido para {label} ({iface}): "
                        "não utilize endereço de rede ou broadcast."
                    )
        if fgt_tun.network.overlaps(fgt_net) or fgt_tun.network.overlaps(pa_net):
            raise ValueError(
                f"A sub-rede do túnel ({fgt_tun.network}) sobrepõe uma sub-rede protegida."
            )
        if fgt_wan in fgt_tun.network or pa_wan in fgt_tun.network:
            raise ValueError(
                f"A sub-rede do túnel ({fgt_tun.network}) sobrepõe um endereço WAN."
            )
        if not any(
            fgt_tun.network.subnet_of(net) for net in _RECOMMENDED_TUNNEL_NETWORKS
        ):
            warnings.append(
                f"Sub-rede de túnel '{fgt_tun.network}' fora das faixas RFC 1918 e "
                "RFC 3927 (169.254.0.0/16): utilizar apenas quando exigido pelo "
                "cenário de laboratório."
            )

    if not spec.fgt_local_id.strip() or not spec.pa_local_id.strip():
        raise ValueError("Identificadores IKE (local_id) de ambos os lados são obrigatórios.")

    if spec.fgt_local_id.strip() == spec.pa_local_id.strip():
        raise ValueError("Os identificadores IKE de FortiGate e Palo Alto devem ser distintos.")

    crypto = spec.crypto
    if crypto.ike_version != 2:
        raise ValueError("O baseline da Parte 2 exige IKEv2 (ike_version=2).")
    if not crypto.encryption.strip() or not crypto.integrity.strip():
        raise ValueError("Algoritmos de criptografia e integridade são obrigatórios.")
    if crypto.dh_group not in _SUPPORTED_DH_GROUPS:
        raise ValueError(f"Grupo DH não suportado: {crypto.dh_group}.")
    if crypto.phase1_lifetime < 300 or crypto.phase2_lifetime < 300:
        raise ValueError("Os lifetimes de Fase 1 e Fase 2 devem ser iguais ou superiores a 300 s.")

    if crypto.dh_group < 14:
        warnings.append(
            f"Grupo DH {crypto.dh_group} abaixo do baseline corporativo (14+): "
            "utilizar apenas como contingência documentada de laboratório."
        )
    if crypto.encryption.lower() in {"des", "3des"}:
        warnings.append(
            f"Cifra legada '{crypto.encryption}' detectada: "
            "restringir exclusivamente a rede interna isolada."
        )

    return warnings


class VpnOrchestrator:
    """Coordena inspeção de drift, backup, aplicação transacional e validação."""

    def __init__(
        self,
        fgt_driver: FirewallVpnDriver,
        pa_driver: FirewallVpnDriver,
        backup_dir: Path = Path("backups"),
    ) -> None:
        self.fgt_driver = fgt_driver
        self.pa_driver = pa_driver
        self.backup_dir = backup_dir

    def _collect_statuses(self, spec: TunnelSpec, report: OrchestrationReport) -> None:
        for driver in (self.pa_driver, self.fgt_driver):
            try:
                report.statuses[driver.vendor_name] = driver.get_tunnel_status(spec)
            except DriverError as exc:
                report.warnings.append(
                    f"Falha ao consultar estado operacional em {driver.vendor_name}: {exc}"
                )

    def run(
        self,
        spec: TunnelSpec,
        *,
        dry_run: bool = False,
        skip_backup: bool = False,
    ) -> OrchestrationReport:
        """Executa o fluxo completo ou apenas simulação (dry-run)."""
        warnings = validate_spec(spec)
        report = OrchestrationReport(
            tunnel_name=spec.name,
            dry_run=dry_run,
            warnings=warnings,
        )

        # 1. Inspeção de drift (somente leitura)
        try:
            pa_drift = self.pa_driver.inspect_vpn_drift(spec)
            fgt_drift = self.fgt_driver.inspect_vpn_drift(spec)
        except DriverError as exc:
            report.error = f"Falha na inspeção prévia de drift: {exc}"
            return report

        report.drift_before = [*pa_drift, *fgt_drift]

        if dry_run:
            return report

        # 2. Idempotência estrita: sem divergências, evita backups e commits redundantes
        if not report.drift_before:
            self._collect_statuses(spec, report)
            return report

        # 3. Backup pré-alteração
        if not skip_backup:
            try:
                if pa_drift:
                    pa_backup = self.pa_driver.export_backup(self.backup_dir, "pre_change")
                    report.backups[self.pa_driver.vendor_name] = str(pa_backup)
                if fgt_drift:
                    fgt_backup = self.fgt_driver.export_backup(self.backup_dir, "pre_change")
                    report.backups[self.fgt_driver.vendor_name] = str(fgt_backup)
            except DriverError as exc:
                report.error = f"Falha ao gerar backup pré-alteração (abortado sem escrita): {exc}"
                return report

        # 4. Aplicação ordenada: PA candidate-config -> FGT running-config -> PA commit
        pa_dirty = False
        fgt_attempted = False

        try:
            if pa_drift:
                pa_dirty = True
                report.actions[self.pa_driver.vendor_name] = self.pa_driver.apply_vpn_config(spec)

            if fgt_drift:
                fgt_attempted = True
                report.actions[self.fgt_driver.vendor_name] = self.fgt_driver.apply_vpn_config(spec)

            if pa_dirty:
                report.commit_result = self.pa_driver.commit_if_needed()
                pa_dirty = False

        except Exception as exc:  # noqa: BLE001 — captura falha parcial entre fabricantes
            report.error = str(exc)
            if pa_dirty:
                try:
                    self.pa_driver.discard_pending_changes()
                except Exception as discard_exc:  # noqa: BLE001
                    report.warnings.append(
                        f"Falha ao descartar candidate-config no Palo Alto: {discard_exc}"
                    )
            if fgt_attempted:
                report.partial_failure = True
                report.warnings.append(
                    "Estado parcial possível no FortiGate (running-config imediato): "
                    "reverta ou valide manualmente a partir do backup pré-alteração."
                )
            return report

        # 5. Pós-validação operacional (IKE SA / IPsec SA)
        self._collect_statuses(spec, report)
        return report
