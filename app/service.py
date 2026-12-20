from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from app.drivers.base import SwitchDriver, VlanConfig
from app.drivers.restconf import RestconfError

DEFAULT_HOSTNAME = "SWITCH_AUTOMATIZADO"
DEFAULT_VLANS: tuple[VlanConfig, ...] = (
    VlanConfig(vlan_id=10, name="VLAN_DADOS"),
    VlanConfig(vlan_id=20, name="VLAN_VOZ"),
    VlanConfig(vlan_id=50, name="VLAN_SEGURANÇA"),
)
SYSTEM_VLAN_IDS = frozenset({1, 1002, 1003, 1004, 1005})
HOSTNAME_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,62}$")


class InputValidationError(ValueError):
    """Erro de validação sintática dos dados enviados pelo usuário."""


@dataclass(frozen=True)
class ValidationIssue:
    severity: str  # "error" | "warning"
    scope: str  # "hostname" | "vlan"
    target: str
    expected: str
    actual: str
    message: str


@dataclass
class ValidationReport:
    is_compliant: bool
    checked_at: str
    hostname_expected: str
    hostname_actual: str
    vlan_checks: list[dict[str, str | int]] = field(default_factory=list)
    extra_vlans: list[VlanConfig] = field(default_factory=list)
    issues: list[ValidationIssue] = field(default_factory=list)


@dataclass
class AutomationResult:
    operation: str
    actions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    saved_nvram: bool = False
    backup_filename: str | None = None
    validation: ValidationReport | None = None
    error: str | None = None


def _normalize_ascii(value: str) -> str:
    return unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode("ascii")


def _safe_filename_part(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "_", value.strip())
    return cleaned.strip("_") or "switch"


def validate_inputs(
    hostname: str,
    vlans: list[VlanConfig],
    *,
    normalize_ascii: bool = False,
) -> tuple[str, list[VlanConfig], list[str]]:
    warnings: list[str] = []
    clean_hostname = hostname.strip()

    if not HOSTNAME_PATTERN.match(clean_hostname):
        raise InputValidationError(
            "Hostname inválido. Utilize de 1 a 63 caracteres iniciando por letra "
            "(permitidos: letras, números, hífen e sublinhado)."
        )

    if not vlans:
        raise InputValidationError("Informe ao menos uma VLAN para configurar ou validar.")

    seen_ids: set[int] = set()
    clean_vlans: list[VlanConfig] = []

    for vlan in vlans:
        if not (1 <= vlan.vlan_id <= 4094) or vlan.vlan_id in SYSTEM_VLAN_IDS:
            raise InputValidationError(
                f"VLAN {vlan.vlan_id} inválida ou reservada pelo sistema "
                "(permitido: 2 a 4094, exceto 1002–1005)."
            )

        if vlan.vlan_id in seen_ids:
            raise InputValidationError(f"VLAN {vlan.vlan_id} duplicada no formulário.")
        seen_ids.add(vlan.vlan_id)

        raw_name = vlan.name.strip()
        if not raw_name:
            raise InputValidationError(f"O nome da VLAN {vlan.vlan_id} não pode estar vazio.")

        if any(ch.isspace() for ch in raw_name):
            raise InputValidationError(
                f"O nome da VLAN {vlan.vlan_id} ('{raw_name}') não pode conter espaços."
            )

        if normalize_ascii and not raw_name.isascii():
            normalized = _normalize_ascii(raw_name)
            warnings.append(
                f"Nome da VLAN {vlan.vlan_id} normalizado de '{raw_name}' para '{normalized}' "
                "para compatibilidade ASCII com Cisco IOS XE."
            )
            raw_name = normalized
        elif not raw_name.isascii():
            warnings.append(
                f"A VLAN {vlan.vlan_id} ('{raw_name}') contém caracteres não ASCII; "
                "caso o switch rejeite a escrita, habilite a opção de normalização ASCII."
            )

        if len(raw_name) > 32:
            raise InputValidationError(
                f"O nome da VLAN {vlan.vlan_id} excede o limite de 32 caracteres do IOS XE."
            )

        clean_vlans.append(VlanConfig(vlan_id=vlan.vlan_id, name=raw_name))

    clean_vlans.sort(key=lambda item: item.vlan_id)
    return clean_hostname, clean_vlans, warnings


class AutomationService:
    """Orquestra consulta, configuração idempotente, backup e validação de conformidade."""

    def __init__(self, driver: SwitchDriver, backup_dir: Path) -> None:
        self.driver = driver
        self.backup_dir = backup_dir
        self.backup_dir.mkdir(parents=True, exist_ok=True)

    def inspect_state(self) -> dict[str, object]:
        hostname = self.driver.get_hostname()
        vlans = self.driver.get_vlans()
        sorted_vlans = [vlans[vid] for vid in sorted(vlans)]
        custom_vlans = [v for v in sorted_vlans if v.vlan_id not in SYSTEM_VLAN_IDS]
        return {
            "hostname": hostname,
            "vlans": sorted_vlans,
            "custom_vlans": custom_vlans,
            "checked_at": datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
        }

    def create_backup(self, hostname_hint: str | None = None) -> Path:
        hostname = hostname_hint or self.driver.get_hostname()
        content, ext = self.driver.get_running_config()
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{_safe_filename_part(hostname)}_{timestamp}.{ext}"
        backup_path = self.backup_dir / filename
        backup_path.write_text(content, encoding="utf-8")
        return backup_path

    def validate_state(
        self,
        desired_hostname: str,
        desired_vlans: list[VlanConfig],
    ) -> ValidationReport:
        actual_hostname = self.driver.get_hostname()
        actual_vlans = self.driver.get_vlans()
        checked_at = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

        issues: list[ValidationIssue] = []
        vlan_checks: list[dict[str, str | int]] = []

        if actual_hostname != desired_hostname:
            issues.append(
                ValidationIssue(
                    severity="error",
                    scope="hostname",
                    target="hostname",
                    expected=desired_hostname,
                    actual=actual_hostname or "(vazio)",
                    message=(
                        f"Divergência de hostname: esperado '{desired_hostname}', "
                        f"encontrado '{actual_hostname}'."
                    ),
                )
            )

        desired_ids = {v.vlan_id for v in desired_vlans}
        for desired in desired_vlans:
            current = actual_vlans.get(desired.vlan_id)
            if current is None:
                status = "ausente"
                actual_name = "(não existe)"
                issues.append(
                    ValidationIssue(
                        severity="error",
                        scope="vlan",
                        target=f"VLAN {desired.vlan_id}",
                        expected=desired.name,
                        actual=actual_name,
                        message=(
                            f"VLAN {desired.vlan_id} ausente no switch "
                            f"(esperado: '{desired.name}')."
                        ),
                    )
                )
            elif current.name != desired.name:
                status = "divergente"
                actual_name = current.name
                issues.append(
                    ValidationIssue(
                        severity="error",
                        scope="vlan",
                        target=f"VLAN {desired.vlan_id}",
                        expected=desired.name,
                        actual=actual_name,
                        message=(
                            f"Nome divergente na VLAN {desired.vlan_id}: esperado "
                            f"'{desired.name}', encontrado '{actual_name}'."
                        ),
                    )
                )
            else:
                status = "ok"
                actual_name = current.name

            vlan_checks.append(
                {
                    "vlan_id": desired.vlan_id,
                    "expected_name": desired.name,
                    "actual_name": actual_name,
                    "status": status,
                }
            )

        extra_vlans = [
            actual_vlans[vid]
            for vid in sorted(actual_vlans)
            if vid not in desired_ids and vid not in SYSTEM_VLAN_IDS
        ]
        if extra_vlans:
            summary = ", ".join(f"{v.vlan_id} ({v.name})" for v in extra_vlans)
            issues.append(
                ValidationIssue(
                    severity="warning",
                    scope="vlan",
                    target="VLANs extras",
                    expected="Somente VLANs declaradas",
                    actual=f"{len(extra_vlans)} adicional(is)",
                    message=(
                        "Configuração adicional não padrão detectada no switch "
                        f"(preservada por segurança): {summary}."
                    ),
                )
            )

        is_compliant = not any(issue.severity == "error" for issue in issues)
        return ValidationReport(
            is_compliant=is_compliant,
            checked_at=checked_at,
            hostname_expected=desired_hostname,
            hostname_actual=actual_hostname,
            vlan_checks=vlan_checks,
            extra_vlans=extra_vlans,
            issues=issues,
        )

    def apply_configuration(
        self,
        hostname: str,
        vlans: list[VlanConfig],
        *,
        save_nvram: bool = True,
        create_backup: bool = True,
        normalize_ascii: bool = False,
    ) -> AutomationResult:
        clean_hostname, clean_vlans, warnings = validate_inputs(
            hostname,
            vlans,
            normalize_ascii=normalize_ascii,
        )
        result = AutomationResult(operation="apply", warnings=warnings)

        try:
            current_hostname = self.driver.get_hostname()
            current_vlans = self.driver.get_vlans()

            if current_hostname != clean_hostname:
                self.driver.set_hostname(clean_hostname)
                result.actions.append(
                    f"Hostname alterado de '{current_hostname}' para '{clean_hostname}'."
                )
            else:
                result.actions.append(
                    f"Hostname '{clean_hostname}' já estava em conformidade."
                )

            for vlan in clean_vlans:
                existing = current_vlans.get(vlan.vlan_id)
                if existing is None:
                    self.driver.upsert_vlan(vlan)
                    result.actions.append(
                        f"VLAN {vlan.vlan_id} criada com o nome '{vlan.name}'."
                    )
                elif existing.name != vlan.name:
                    self.driver.upsert_vlan(vlan)
                    result.actions.append(
                        f"VLAN {vlan.vlan_id} atualizada de '{existing.name}' para '{vlan.name}'."
                    )
                else:
                    result.actions.append(
                        f"VLAN {vlan.vlan_id} ('{vlan.name}') já estava em conformidade."
                    )

            if save_nvram:
                self.driver.save_config()
                result.saved_nvram = True
                result.actions.append("Configuração salva na NVRAM (cisco-ia:save-config).")

            if create_backup:
                backup_path = self.create_backup(hostname_hint=clean_hostname)
                result.backup_filename = backup_path.name
                result.actions.append(f"Backup local gerado: backups/{backup_path.name}")

        except RestconfError as exc:
            result.error = str(exc)

        try:
            result.validation = self.validate_state(clean_hostname, clean_vlans)
        except RestconfError as exc:
            if not result.error:
                result.error = f"Falha na validação pós-mudança: {exc}"

        return result
