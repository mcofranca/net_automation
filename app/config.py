from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _parse_bool(value: str, default: bool = False) -> bool:
    if not value:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class SwitchSettings:
    host: str
    port: int
    username: str
    password: str
    verify_ssl: bool
    timeout: int
    backup_dir: Path


def load_settings() -> SwitchSettings:
    host = os.getenv("SWITCH_HOST", "").strip()
    username = os.getenv("SWITCH_USER", "").strip()
    password = os.getenv("SWITCH_PASS", "")

    missing = [
        name
        for name, val in (
            ("SWITCH_HOST", host),
            ("SWITCH_USER", username),
            ("SWITCH_PASS", password),
        )
        if not val
    ]
    if missing:
        raise ValueError(
            f"Variáveis obrigatórias ausentes no arquivo .env: {', '.join(missing)}"
        )

    backup_dir = BASE_DIR / os.getenv("BACKUP_DIR", "backups")
    backup_dir.mkdir(parents=True, exist_ok=True)

    return SwitchSettings(
        host=host,
        port=int(os.getenv("SWITCH_PORT", "443")),
        username=username,
        password=password,
        verify_ssl=_parse_bool(os.getenv("SWITCH_VERIFY_SSL", "false"), default=False),
        timeout=int(os.getenv("SWITCH_TIMEOUT", "15")),
        backup_dir=backup_dir,
    )
