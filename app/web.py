from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from flask import Flask, abort, render_template, request, send_from_directory

from app.config import SwitchSettings, load_settings
from app.drivers.base import VlanConfig
from app.drivers.fortios import FortiOsVpnDriver
from app.drivers.panos import PanOsVpnDriver
from app.drivers.restconf import RestconfDriver, RestconfError
from app.drivers.vpn_base import (
    DriverError,
    TunnelSpec,
    TunnelStatus,
    VpnCryptoProfile,
)
from app.service import (
    DEFAULT_HOSTNAME,
    DEFAULT_VLANS,
    AutomationResult,
    AutomationService,
    InputValidationError,
    validate_inputs,
)
from app.vpn_config import VpnEnvironment, load_vpn_settings
from app.vpn_service import OrchestrationReport, VpnOrchestrator

app = Flask(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BACKUP_DIR = PROJECT_ROOT / "backups"
ALLOWED_BACKUP_SUFFIXES = {".json", ".xml", ".conf"}


def _get_backup_dir(settings: SwitchSettings | None) -> Path:
    if settings is not None:
        return settings.backup_dir.resolve()
    return DEFAULT_BACKUP_DIR.resolve()


def _list_backups(
    backup_dir: Path,
    suffixes: set[str] | None = None,
) -> list[dict[str, str]]:
    allowed = suffixes or {".json"}
    if not backup_dir.exists():
        return []
    files = sorted(
        (
            p
            for p in backup_dir.iterdir()
            if p.is_file() and p.suffix.lower() in allowed
        ),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    items: list[dict[str, str]] = []
    for path in files[:15]:
        size_kb = max(1, round(path.stat().st_size / 1024))
        items.append({"name": path.name, "size": f"{size_kb} KB"})
    return items


def _parse_vlan_form() -> list[dict[str, str]]:
    ids = request.form.getlist("vlan_id")
    names = request.form.getlist("vlan_name")
    rows: list[dict[str, str]] = []
    for raw_id, raw_name in zip(ids, names):
        vid = raw_id.strip()
        name = raw_name.strip()
        if not vid and not name:
            continue
        rows.append({"vlan_id": vid, "name": name})
    return rows


def _to_vlan_configs(rows: list[dict[str, str]]) -> list[VlanConfig]:
    vlans: list[VlanConfig] = []
    for idx, row in enumerate(rows, start=1):
        if not row["vlan_id"].isdigit():
            raise InputValidationError(
                f"Linha {idx}: o ID da VLAN deve ser um número inteiro (recebido: '{row['vlan_id']}')."
            )
        vlans.append(VlanConfig(vlan_id=int(row["vlan_id"]), name=row["name"]))
    return vlans


def _get_settings_safe() -> tuple[SwitchSettings | None, str | None]:
    try:
        return load_settings(), None
    except ValueError as exc:
        return None, str(exc)


def _get_vpn_settings_safe() -> tuple[VpnEnvironment | None, str | None]:
    try:
        return load_vpn_settings(), None
    except ValueError as exc:
        return None, str(exc)


def _default_vpn_form(vpn_env: VpnEnvironment | None) -> dict[str, Any]:
    if vpn_env is None:
        return {
            "name": "",
            "fgt_wan_ip": "",
            "pa_wan_ip": "",
            "fgt_local_id": "",
            "pa_local_id": "",
            "fgt_protected_subnet": "",
            "pa_protected_subnet": "",
            "fgt_tunnel_ip": "",
            "pa_tunnel_ip": "",           
            "ike_version": "2",
            "encryption": "aes256",
            "integrity": "sha256",
            "dh_group": "14",
            "pfs_enabled": True,
            "phase1_lifetime": "28800",
            "phase2_lifetime": "3600",
            "create_backup": True,
        }
    t = vpn_env.tunnel
    c = t.crypto
    return {
        "name": t.name,
        "fgt_wan_ip": t.fgt_wan_ip,
        "pa_wan_ip": t.pa_wan_ip,
        "fgt_local_id": t.fgt_local_id,
        "pa_local_id": t.pa_local_id,
        "fgt_protected_subnet": t.fgt_protected_subnet,
        "pa_protected_subnet": t.pa_protected_subnet,
        "fgt_tunnel_ip": t.fgt_tunnel_ip,
        "pa_tunnel_ip": t.pa_tunnel_ip,
        "ike_version": str(c.ike_version),
        "encryption": c.encryption.lower(),
        "integrity": c.integrity.lower(),
        "dh_group": str(c.dh_group),
        "pfs_enabled": c.pfs_enabled,
        "phase1_lifetime": str(c.phase1_lifetime),
        "phase2_lifetime": str(c.phase2_lifetime),
        "create_backup": True,
    }


def _parse_vpn_form() -> tuple[dict[str, Any], str]:
    raw_psk = request.form.get("psk", "").strip()
    form_values: dict[str, Any] = {
        "name": request.form.get("name", "").strip(),
        "fgt_wan_ip": request.form.get("fgt_wan_ip", "").strip(),
        "pa_wan_ip": request.form.get("pa_wan_ip", "").strip(),
        "fgt_local_id": request.form.get("fgt_local_id", "").strip(),
        "pa_local_id": request.form.get("pa_local_id", "").strip(),
        "fgt_protected_subnet": request.form.get("fgt_protected_subnet", "").strip(),
        "pa_protected_subnet": request.form.get("pa_protected_subnet", "").strip(),
        "fgt_tunnel_ip": request.form.get("fgt_tunnel_ip", "").strip(),
        "pa_tunnel_ip": request.form.get("pa_tunnel_ip", "").strip(),
        "ike_version": request.form.get("ike_version", "2").strip(),
        "encryption": request.form.get("encryption", "aes256").strip().lower(),
        "integrity": request.form.get("integrity", "sha256").strip().lower(),
        "dh_group": request.form.get("dh_group", "14").strip(),
        "pfs_enabled": request.form.get("pfs_enabled") == "on",
        "phase1_lifetime": request.form.get("phase1_lifetime", "28800").strip(),
        "phase2_lifetime": request.form.get("phase2_lifetime", "3600").strip(),
        "create_backup": request.form.get("create_backup") == "on",
    }
    return form_values, raw_psk


def _parse_form_int(raw: str, label: str) -> int:
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"Valor inteiro inválido para {label}: {raw!r}") from exc


def _build_tunnel_spec(
    form_values: dict[str, Any],
    raw_psk: str,
    fallback_psk: str,
    fallback_fgt_tunnel_ip: str = "",
    fallback_pa_tunnel_ip: str = "",
) -> TunnelSpec:
    crypto = VpnCryptoProfile(
        ike_version=_parse_form_int(form_values["ike_version"], "IKE Version"),
        encryption=form_values["encryption"],
        integrity=form_values["integrity"],
        dh_group=_parse_form_int(form_values["dh_group"], "DH Group"),
        pfs_enabled=bool(form_values["pfs_enabled"]),
        phase1_lifetime=_parse_form_int(
            form_values["phase1_lifetime"], "Lifetime Fase 1"
        ),
        phase2_lifetime=_parse_form_int(
            form_values["phase2_lifetime"], "Lifetime Fase 2"
        ),
    )
    return TunnelSpec(
        name=form_values["name"],
        psk=raw_psk or fallback_psk,
        fgt_wan_ip=form_values["fgt_wan_ip"],
        pa_wan_ip=form_values["pa_wan_ip"],
        fgt_local_id=form_values["fgt_local_id"],
        pa_local_id=form_values["pa_local_id"],
        fgt_protected_subnet=form_values["fgt_protected_subnet"],
        pa_protected_subnet=form_values["pa_protected_subnet"],
        fgt_tunnel_ip=form_values.get("fgt_tunnel_ip") or fallback_fgt_tunnel_ip,
        pa_tunnel_ip=form_values.get("pa_tunnel_ip") or fallback_pa_tunnel_ip,
        crypto=crypto,
    )



def _build_vpn_drivers(
    vpn_env: VpnEnvironment,
) -> tuple[FortiOsVpnDriver, PanOsVpnDriver]:
    fgt = FortiOsVpnDriver(
        host=vpn_env.fortigate.host,
        api_token=vpn_env.fortigate.api_token,
        verify_ssl=vpn_env.fortigate.verify_ssl,
        timeout=vpn_env.fortigate.timeout,
    )
    pa = PanOsVpnDriver(
        host=vpn_env.paloalto.host,
        username=vpn_env.paloalto.username,
        password=vpn_env.paloalto.password,
        port=vpn_env.paloalto.port,
        verify_ssl=vpn_env.paloalto.verify_ssl,
        timeout=vpn_env.paloalto.timeout,
    )
    return fgt, pa


@app.route("/", methods=["GET", "POST"])
def index() -> str:
    settings, config_error = _get_settings_safe()
    form_hostname = DEFAULT_HOSTNAME
    form_vlans = [{"vlan_id": str(v.vlan_id), "name": v.name} for v in DEFAULT_VLANS]
    save_nvram = True
    create_backup = True
    normalize_ascii = False

    result: AutomationResult | None = None
    snapshot: dict[str, object] | None = None
    error_message: str | None = config_error

    if request.method == "POST" and settings is not None:
        action = request.form.get("action", "inspect")
        form_hostname = request.form.get("hostname", "").strip()
        form_vlans = _parse_vlan_form()
        save_nvram = request.form.get("save_nvram") == "on"
        create_backup = request.form.get("create_backup") == "on"
        normalize_ascii = request.form.get("normalize_ascii") == "on"

        try:
            with RestconfDriver(settings) as driver:
                service = AutomationService(driver, settings.backup_dir)

                if action == "inspect":
                    snapshot = service.inspect_state()
                elif action == "backup":
                    backup_path = service.create_backup()
                    result = AutomationResult(
                        operation="backup",
                        actions=[f"Backup local gerado: backups/{backup_path.name}"],
                        backup_filename=backup_path.name,
                    )
                elif action == "validate":
                    vlan_objs = _to_vlan_configs(form_vlans)
                    clean_host, clean_vlans, warnings = validate_inputs(
                        form_hostname,
                        vlan_objs,
                        normalize_ascii=normalize_ascii,
                    )
                    report = service.validate_state(clean_host, clean_vlans)
                    result = AutomationResult(
                        operation="validate",
                        actions=["Consulta de validação concluída sem alterar o switch."],
                        warnings=warnings,
                        validation=report,
                    )
                elif action == "apply":
                    vlan_objs = _to_vlan_configs(form_vlans)
                    result = service.apply_configuration(
                        form_hostname,
                        vlan_objs,
                        save_nvram=save_nvram,
                        create_backup=create_backup,
                        normalize_ascii=normalize_ascii,
                    )
                    if result.error:
                        error_message = result.error
                else:
                    error_message = f"Ação desconhecida: {action}"

        except (InputValidationError, RestconfError) as exc:
            error_message = str(exc)

    if not form_vlans:
        form_vlans = [{"vlan_id": "", "name": ""}]

    backups = _list_backups(_get_backup_dir(settings), {".json"}) if settings is not None else []
    target_label = f"{settings.host}:{settings.port}" if settings is not None else "não configurado"

    return render_template(
        "index.html",
        target_label=target_label,
        form_hostname=form_hostname,
        form_vlans=form_vlans,
        save_nvram=save_nvram,
        create_backup=create_backup,
        normalize_ascii=normalize_ascii,
        result=result,
        snapshot=snapshot,
        error_message=error_message,
        backups=backups,
    )


@app.route("/vpn", methods=["GET", "POST"])
def vpn_dashboard() -> str:
    switch_settings, _ = _get_settings_safe()
    vpn_env, config_error = _get_vpn_settings_safe()
    backup_dir = _get_backup_dir(switch_settings)

    form_values = _default_vpn_form(vpn_env)
    report: OrchestrationReport | None = None
    backup_links: dict[str, str] = {}
    statuses: dict[str, TunnelStatus] = {}
    status_warnings: list[str] = []
    error_message: str | None = config_error

    if request.method == "POST" and vpn_env is not None:
        action = request.form.get("action", "dry_run")
        form_values, raw_psk = _parse_vpn_form()

        try:
            spec = _build_tunnel_spec(
                form_values,
                raw_psk,
                vpn_env.tunnel.psk,
                fallback_fgt_tunnel_ip=vpn_env.tunnel.fgt_tunnel_ip,
                fallback_pa_tunnel_ip=vpn_env.tunnel.pa_tunnel_ip,
            )

            fgt_driver, pa_driver = _build_vpn_drivers(vpn_env)

            if action == "status":
                for driver in (pa_driver, fgt_driver):
                    try:
                        statuses[driver.vendor_name] = driver.get_tunnel_status(spec)
                    except DriverError as exc:
                        status_warnings.append(
                            f"Falha ao consultar estado operacional em {driver.vendor_name}: {exc}"
                        )
            elif action in {"dry_run", "apply"}:
                orchestrator = VpnOrchestrator(
                    fgt_driver,
                    pa_driver,
                    backup_dir=backup_dir,
                )
                report = orchestrator.run(
                    spec,
                    dry_run=(action == "dry_run"),
                    skip_backup=not bool(form_values["create_backup"]),
                )
                backup_links = {
                    vendor: Path(path_str).name
                    for vendor, path_str in report.backups.items()
                }
                statuses = dict(report.statuses)
                if report.error:
                    error_message = report.error
            else:
                error_message = f"Ação desconhecida: {action}"

        except (ValueError, DriverError) as exc:
            error_message = str(exc)

    backups = _list_backups(backup_dir, {".xml", ".conf"})
    fgt_label = (
        f"{vpn_env.fortigate.host}:{vpn_env.fortigate.port}"
        if vpn_env is not None
        else "não configurado"
    )
    pa_label = (
        f"{vpn_env.paloalto.host}:{vpn_env.paloalto.port}"
        if vpn_env is not None
        else "não configurado"
    )

    return render_template(
        "vpn.html",
        fgt_label=fgt_label,
        pa_label=pa_label,
        form=form_values,
        report=report,
        backup_links=backup_links,
        statuses=statuses,
        status_warnings=status_warnings,
        error_message=error_message,
        backups=backups,
        vpn_ready=(vpn_env is not None),
    )


@app.route("/backups/<path:filename>")
def download_backup(filename: str):
    settings, _ = _get_settings_safe()
    backup_dir = _get_backup_dir(settings)
    target = (backup_dir / filename).resolve()
    if (
        target.parent != backup_dir
        or not target.is_file()
        or target.suffix.lower() not in ALLOWED_BACKUP_SUFFIXES
    ):
        abort(404)
    return send_from_directory(backup_dir, target.name, as_attachment=True)


if __name__ == "__main__":
    port = int(os.getenv("FLASK_PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=False)
