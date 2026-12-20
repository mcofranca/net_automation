from __future__ import annotations

import os
from pathlib import Path

from flask import Flask, abort, render_template, request, send_from_directory

from app.config import SwitchSettings, load_settings
from app.drivers.base import VlanConfig
from app.drivers.restconf import RestconfDriver, RestconfError
from app.service import (
    DEFAULT_HOSTNAME,
    DEFAULT_VLANS,
    AutomationResult,
    AutomationService,
    InputValidationError,
    validate_inputs,
)

app = Flask(__name__)


def _list_backups(backup_dir: Path) -> list[dict[str, str]]:
    if not backup_dir.exists():
        return []
    files = sorted(
        (p for p in backup_dir.iterdir() if p.is_file() and p.suffix == ".json"),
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

    backups = _list_backups(settings.backup_dir) if settings is not None else []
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


@app.route("/backups/<path:filename>")
def download_backup(filename: str):
    settings, _ = _get_settings_safe()
    if settings is None:
        abort(404)
    target = (settings.backup_dir / filename).resolve()
    if target.parent != settings.backup_dir.resolve() or not target.is_file():
        abort(404)
    return send_from_directory(settings.backup_dir, target.name, as_attachment=True)


if __name__ == "__main__":
    port = int(os.getenv("FLASK_PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=False)
