from __future__ import annotations

import json
from typing import Any, Iterable

import requests
import urllib3

from app.config import SwitchSettings
from app.drivers.base import SwitchDriver, VlanConfig


class RestconfError(RuntimeError):
    """Exceção levantada em falhas de comunicação ou resposta inválida da API RESTCONF."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def _extract_error_detail(response: requests.Response) -> str:
    raw = (response.text or "").strip()
    if not raw:
        return response.reason or "Resposta vazia do equipamento."

    try:
        payload = response.json()
    except ValueError:
        return raw[:400]

    errors = (
        payload.get("ietf-restconf:errors", {}).get("error")
        if isinstance(payload, dict)
        else None
    )
    if isinstance(errors, list) and errors:
        messages = []
        for err in errors:
            if not isinstance(err, dict):
                continue
            tag = err.get("error-tag", "")
            msg = err.get("error-message", "")
            app_tag = err.get("error-app-tag", "")
            parts = [p for p in (tag, app_tag, msg) if p]
            if parts:
                messages.append(" | ".join(parts))
        if messages:
            return "; ".join(messages)

    return raw[:400]


class RestconfDriver(SwitchDriver):
    """Driver Cisco IOS XE baseado em RESTCONF (RFC 8040 / YANG JSON)."""

    MEDIA_TYPE = "application/yang-data+json"

    def __init__(self, settings: SwitchSettings) -> None:
        self.settings = settings
        self.base_url = f"https://{settings.host}:{settings.port}/restconf"
        self.session = requests.Session()
        self.session.auth = (settings.username, settings.password)
        self.session.verify = settings.verify_ssl
        self.session.headers.update({"Accept": self.MEDIA_TYPE})

        if not settings.verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def __enter__(self) -> RestconfDriver:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def close(self) -> None:
        self.session.close()

    def _request(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        timeout: int | None = None,
        allow_404: bool = False,
    ) -> requests.Response:
        url = f"{self.base_url}{path}"
        headers = {"Content-Type": self.MEDIA_TYPE} if payload is not None else None
        effective_timeout = timeout or self.settings.timeout

        try:
            response = self.session.request(
                method=method,
                url=url,
                json=payload,
                headers=headers,
                timeout=effective_timeout,
            )
        except requests.Timeout as exc:
            raise RestconfError(
                f"Tempo esgotado ({effective_timeout}s) ao executar {method} {path}."
            ) from exc
        except requests.RequestException as exc:
            raise RestconfError(
                f"Falha de conexão com {self.settings.host}:{self.settings.port}: {exc}"
            ) from exc

        if allow_404 and response.status_code == 404:
            return response

        if not response.ok:
            detail = _extract_error_detail(response)
            raise RestconfError(
                f"Erro RESTCONF HTTP {response.status_code} em {method} {path}: {detail}",
                status_code=response.status_code,
            )

        return response

    def get_hostname(self) -> str:
        response = self._request("GET", "/data/Cisco-IOS-XE-native:native/hostname")
        data = response.json()
        return str(data.get("Cisco-IOS-XE-native:hostname", "")).strip()

    def set_hostname(self, hostname: str) -> None:
        payload = {"Cisco-IOS-XE-native:hostname": hostname}
        self._request("PUT", "/data/Cisco-IOS-XE-native:native/hostname", payload=payload)

    def get_vlan(self, vlan_id: int) -> VlanConfig | None:
        response = self._request(
            "GET",
            f"/data/Cisco-IOS-XE-vlan-oper:vlans/vlan={vlan_id}",
            allow_404=True,
        )
        if response.status_code in (204, 404) or not response.text.strip():
            return None

        data = response.json()
        items = data.get("Cisco-IOS-XE-vlan-oper:vlan", [])
        if isinstance(items, dict):
            items = [items]
        if not items:
            return None

        entry = items[0]
        vid = int(entry["id"])
        name = str(entry.get("name") or f"VLAN{vid:04d}")
        return VlanConfig(vlan_id=vid, name=name)

    def get_vlans(self, vlan_ids: Iterable[int] | None = None) -> dict[int, VlanConfig]:
        response = self._request("GET", "/data/Cisco-IOS-XE-vlan-oper:vlans")
        if response.status_code == 204 or not response.text.strip():
            return {}

        data = response.json()
        items = data.get("Cisco-IOS-XE-vlan-oper:vlans", {}).get("vlan", [])
        if isinstance(items, dict):
            items = [items]

        filter_set = set(vlan_ids) if vlan_ids is not None else None
        result: dict[int, VlanConfig] = {}

        for entry in items:
            vid = int(entry["id"])
            if filter_set is not None and vid not in filter_set:
                continue
            name = str(entry.get("name") or f"VLAN{vid:04d}")
            result[vid] = VlanConfig(vlan_id=vid, name=name)

        return result

    def upsert_vlan(self, vlan: VlanConfig) -> None:
        payload = {
            "Cisco-IOS-XE-vlan:vlan-list": [
                {
                    "id": vlan.vlan_id,
                    "name": vlan.name,
                }
            ]
        }
        self._request(
            "PUT",
            f"/data/Cisco-IOS-XE-native:native/vlan/Cisco-IOS-XE-vlan:vlan-list={vlan.vlan_id}",
            payload=payload,
        )

    def save_config(self) -> None:
        response = self._request(
            "POST",
            "/operations/cisco-ia:save-config",
            timeout=max(self.settings.timeout, 45),
        )
        if response.status_code == 200 and response.text.strip():
            try:
                data = response.json()
                result_msg = str(data.get("cisco-ia:output", {}).get("result", ""))
                if any(token in result_msg.lower() for token in ("fail", "error")):
                    raise RestconfError(
                        f"Falha ao salvar configuração na NVRAM: {result_msg}",
                        status_code=response.status_code,
                    )
            except ValueError:
                pass

    def get_running_config(self) -> tuple[str, str]:
        response = self._request(
            "GET",
            "/data/Cisco-IOS-XE-native:native",
            timeout=max(self.settings.timeout, 30),
        )
        content = json.dumps(response.json(), indent=2, ensure_ascii=False)
        return content, "json"
