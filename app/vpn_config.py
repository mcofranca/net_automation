"""Carregamento e conversão das variáveis de ambiente da Parte 2 (VPN IPsec)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

from app.drivers.vpn_base import TunnelSpec, VpnCryptoProfile


@dataclass(frozen=True)
class FortiGateSettings:
    """Parâmetros de acesso à REST API do FortiGate-VM."""

    host: str
    port: int
    api_token: str
    verify_ssl: bool
    timeout: int


@dataclass(frozen=True)
class PaloAltoSettings:
    """Parâmetros de acesso à XML API da Palo Alto VM-Series."""

    host: str
    port: int
    username: str
    password: str
    verify_ssl: bool
    timeout: int


@dataclass(frozen=True)
class VpnEnvironment:
    """Configuração agregada da automação VPN multi-vendor."""

    fortigate: FortiGateSettings
    paloalto: PaloAltoSettings
    tunnel: TunnelSpec


def _require_env(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise ValueError(f"Variável de ambiente obrigatória ausente ou vazia: {name}")
    return value


def _parse_bool(raw: str, var_name: str) -> bool:
    normalized = raw.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Valor booleano inválido em {var_name}: {raw!r}")


def _parse_int(raw: str, var_name: str) -> int:
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Valor inteiro inválido em {var_name}: {raw!r}") from exc


def load_vpn_settings(env_path: Path | None = None) -> VpnEnvironment:
    """Carrega credenciais e TunnelSpec a partir do arquivo .env local."""
    load_dotenv(dotenv_path=env_path, override=False)

    fortigate = FortiGateSettings(
        host=_require_env("FGT_HOST"),
        port=_parse_int(os.getenv("FGT_PORT", "443"), "FGT_PORT"),
        api_token=_require_env("FGT_API_TOKEN"),
        verify_ssl=_parse_bool(os.getenv("FGT_VERIFY_SSL", "false"), "FGT_VERIFY_SSL"),
        timeout=_parse_int(os.getenv("FGT_TIMEOUT", "15"), "FGT_TIMEOUT"),
    )

    paloalto = PaloAltoSettings(
        host=_require_env("PA_HOST"),
        port=_parse_int(os.getenv("PA_PORT", "443"), "PA_PORT"),
        username=_require_env("PA_USER"),
        password=_require_env("PA_PASS"),
        verify_ssl=_parse_bool(os.getenv("PA_VERIFY_SSL", "false"), "PA_VERIFY_SSL"),
        timeout=_parse_int(os.getenv("PA_TIMEOUT", "20"), "PA_TIMEOUT"),
    )

    crypto = VpnCryptoProfile(
        ike_version=_parse_int(os.getenv("VPN_IKE_VERSION", "2"), "VPN_IKE_VERSION"),
        encryption=os.getenv("VPN_ENCRYPTION", "aes256").strip().lower(),
        integrity=os.getenv("VPN_INTEGRITY", "sha256").strip().lower(),
        dh_group=_parse_int(os.getenv("VPN_DH_GROUP", "14"), "VPN_DH_GROUP"),
        pfs_enabled=_parse_bool(os.getenv("VPN_PFS_ENABLED", "true"), "VPN_PFS_ENABLED"),
        phase1_lifetime=_parse_int(
            os.getenv("VPN_PHASE1_LIFETIME", "28800"), "VPN_PHASE1_LIFETIME"
        ),
        phase2_lifetime=_parse_int(
            os.getenv("VPN_PHASE2_LIFETIME", "3600"), "VPN_PHASE2_LIFETIME"
        ),
    )

    tunnel = TunnelSpec(
        name=_require_env("VPN_TUNNEL_NAME"),
        psk=_require_env("VPN_PSK"),
        fgt_wan_ip=_require_env("VPN_FGT_WAN_IP"),
        pa_wan_ip=_require_env("VPN_PA_WAN_IP"),
        fgt_local_id=_require_env("VPN_FGT_LOCAL_ID"),
        pa_local_id=_require_env("VPN_PA_LOCAL_ID"),
        fgt_protected_subnet=_require_env("VPN_FGT_PROTECTED_SUBNET"),
        pa_protected_subnet=_require_env("VPN_PA_PROTECTED_SUBNET"),
        fgt_tunnel_ip=os.getenv("FGT_TUNNEL_IP", "").strip(),
        pa_tunnel_ip=os.getenv("PA_TUNNEL_IP", "").strip(),
        crypto=crypto,
    )

    return VpnEnvironment(fortigate=fortigate, paloalto=paloalto, tunnel=tunnel)
