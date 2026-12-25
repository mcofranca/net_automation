from __future__ import annotations

from pathlib import Path

from typing import Any

import pytest

import app.web as web_module
from app.drivers.vpn_base import (
    DriverError,
    TunnelSpec,
    TunnelStatus,
    VpnCryptoProfile,
)
from app.vpn_config import FortiGateSettings, PaloAltoSettings, VpnEnvironment
from app.vpn_service import OrchestrationReport

_FAKE_ENV_PSK = "PskSeguraDeTesteComMaisDe24Chars!"


def _make_vpn_env() -> VpnEnvironment:
    return VpnEnvironment(
        fortigate=FortiGateSettings(
            host="172.17.1.3",
            port=443,
            api_token="fake-fgt-token",
            verify_ssl=False,
            timeout=15,
        ),
        paloalto=PaloAltoSettings(
            host="172.17.1.8",
            port=443,
            username="admin",
            password="fake-pa-password",
            verify_ssl=False,
            timeout=20,
        ),
        tunnel=TunnelSpec(
            name="VPN_FGT_PA_LAB",
            psk=_FAKE_ENV_PSK,
            fgt_wan_ip="172.17.1.3",
            pa_wan_ip="172.17.1.99",
            fgt_local_id="fgt-ipsec.lab",
            pa_local_id="pa-ipsec.lab",
            fgt_protected_subnet="198.18.1.1/32",
            pa_protected_subnet="198.18.2.1/32",
            fgt_tunnel_ip="169.255.1.1/30",
            pa_tunnel_ip="169.255.1.2/30",
            crypto=VpnCryptoProfile(
                ike_version=2,
                encryption="aes256",
                integrity="sha256",
                dh_group=14,
                pfs_enabled=True,
                phase1_lifetime=28800,
                phase2_lifetime=3600,
            ),
        ),
    )


def _make_form_data(**overrides: str) -> dict[str, str]:
    data = {
        "name": "VPN_FGT_PA_LAB",
        "psk": "",
        "fgt_wan_ip": "172.17.1.3",
        "pa_wan_ip": "172.17.1.99",
        "fgt_local_id": "fgt-ipsec.lab",
        "pa_local_id": "pa-ipsec.lab",
        "fgt_protected_subnet": "198.18.1.1/32",
        "pa_protected_subnet": "198.18.2.1/32",
        "fgt_tunnel_ip": "169.254.1.1/30",
        "pa_tunnel_ip": "169.254.1.2/30",
        "ike_version": "2",
        "encryption": "aes256",
        "integrity": "sha256",
        "dh_group": "14",
        "phase1_lifetime": "28800",
        "phase2_lifetime": "3600",
        "pfs_enabled": "on",
        "create_backup": "on",
        "action": "dry_run",
    }
    data.update(overrides)
    return data


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    web_module.app.config["TESTING"] = True
    monkeypatch.setattr(web_module, "DEFAULT_BACKUP_DIR", tmp_path)
    monkeypatch.setattr(
        web_module,
        "_get_settings_safe",
        lambda: (None, "Switch não configurado no teste"),
    )
    monkeypatch.setattr(web_module, "load_vpn_settings", _make_vpn_env)
    return web_module.app.test_client()


class _FakeDriver:
    def __init__(
        self,
        vendor_name: str,
        status: TunnelStatus | None = None,
        error: Exception | None = None,
    ) -> None:
        self.vendor_name = vendor_name
        self._status = status
        self._error = error

    def get_tunnel_status(self, spec: TunnelSpec) -> TunnelStatus:
        if self._error is not None:
            raise self._error
        assert self._status is not None
        return self._status


class TestVpnWebRoutes:
    def test_index_has_navigation_link_to_vpn(self, client) -> None:
        resp = client.get("/")
        html = resp.get_data(as_text=True)

        assert resp.status_code == 200
        assert 'href="/vpn"' in html

    def test_get_vpn_loads_env_without_leaking_psk_and_filters_backups(
        self, client, tmp_path: Path
    ) -> None:
        (tmp_path / "fortigate_pre_change_test.conf").write_text(
            "config system global", encoding="utf-8"
        )
        (tmp_path / "paloalto_pre_change_test.xml").write_text(
            "<config/>", encoding="utf-8"
        )
        (tmp_path / "switch_backup.json").write_text("{}", encoding="utf-8")

        resp = client.get("/vpn")
        html = resp.get_data(as_text=True)

        assert resp.status_code == 200
        assert "FGT 172.17.1.3:443" in html
        assert "PA 172.17.1.8:443" in html
        assert "VPN_FGT_PA_LAB" in html
        assert _FAKE_ENV_PSK not in html
        assert "fortigate_pre_change_test.conf" in html
        assert "paloalto_pre_change_test.xml" in html
        assert "switch_backup.json" not in html

    def test_get_vpn_disables_actions_when_env_invalid(
        self, client, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _fail() -> VpnEnvironment:
            raise ValueError("Variável de ambiente obrigatória ausente: FGT_HOST")

        monkeypatch.setattr(web_module, "load_vpn_settings", _fail)

        resp = client.get("/vpn")
        html = resp.get_data(as_text=True)

        assert resp.status_code == 200
        assert "FGT_HOST" in html
        assert "disabled" in html

    def test_post_dry_run_keeps_env_psk_and_renders_idempotent(
        self, client, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        captured: dict[str, Any] = {}


        class _FakeOrchestrator:
            def __init__(self, fgt, pa, backup_dir: Path) -> None:
                captured["backup_dir"] = backup_dir

            def run(self, spec: TunnelSpec, *, dry_run: bool, skip_backup: bool):
                captured["spec"] = spec
                captured["dry_run"] = dry_run
                captured["skip_backup"] = skip_backup
                return OrchestrationReport(
                    tunnel_name=spec.name,
                    dry_run=dry_run,
                    drift_before=[],
                    warnings=["Cifra legada 'des' detectada"],
                )

        monkeypatch.setattr(
            web_module,
            "_build_vpn_drivers",
            lambda _env: (_FakeDriver("fortigate"), _FakeDriver("paloalto")),
        )
        monkeypatch.setattr(web_module, "VpnOrchestrator", _FakeOrchestrator)

        resp = client.post("/vpn", data=_make_form_data(action="dry_run", psk=""))
        html = resp.get_data(as_text=True)

        assert resp.status_code == 200
        assert captured["dry_run"] is True
        assert captured["skip_backup"] is False
        assert captured["spec"].psk == _FAKE_ENV_PSK
        assert "IDEMPOTENTE" in html
        assert "Cifra legada" in html

    def test_post_apply_with_custom_psk_skip_backup_and_backup_links(
        self, client, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        custom_psk = "OutraPskMuitoSeguraParaTeste123!"
        captured: dict[str, Any] = {}

        class _FakeOrchestrator:
            def __init__(self, fgt, pa, backup_dir: Path) -> None:
                pass

            def run(self, spec: TunnelSpec, *, dry_run: bool, skip_backup: bool):
                captured["spec"] = spec
                captured["dry_run"] = dry_run
                captured["skip_backup"] = skip_backup
                return OrchestrationReport(
                    tunnel_name=spec.name,
                    dry_run=dry_run,
                    backups={
                        "fortigate": r"backups/fortigate_pre_change_test.conf",
                        "paloalto": r"backups/paloalto_pre_change_test.xml",
                    },
                    actions={
                        "paloalto": ["Policy aplicada."],
                        "fortigate": ["Phase1 atualizada."],
                    },
                    commit_result="Commit job 5 concluído (OK) em 20.0s.",
                    statuses={
                        "paloalto": TunnelStatus(
                            vendor="paloalto",
                            tunnel_name=spec.name,
                            ike_sa_up=True,
                            ipsec_sa_up=True,
                            raw_detail="IKE: active; IPsec: active",
                        ),
                        "fortigate": TunnelStatus(
                            vendor="fortigate",
                            tunnel_name=spec.name,
                            ike_sa_up=True,
                            ipsec_sa_up=True,
                            raw_detail="conn=1",
                        ),
                    },
                )

        monkeypatch.setattr(
            web_module,
            "_build_vpn_drivers",
            lambda _env: (_FakeDriver("fortigate"), _FakeDriver("paloalto")),
        )
        monkeypatch.setattr(web_module, "VpnOrchestrator", _FakeOrchestrator)

        data = _make_form_data(
            action="apply", 
            psk=custom_psk,
            fgt_tunnel_ip="169.254.1.1/30",
            pa_tunnel_ip="169.254.1.2/30"
        )
        data.pop("create_backup")
        resp = client.post("/vpn", data=data)
        html = resp.get_data(as_text=True)
        assert resp.status_code == 200
        assert captured["dry_run"] is False
        assert captured["skip_backup"] is True
        assert captured["spec"].psk == custom_psk
        assert captured["spec"].fgt_tunnel_ip == "169.254.1.1/30"
        assert captured["spec"].pa_tunnel_ip == "169.254.1.2/30"       
        assert custom_psk not in html
        assert 'href="/backups/fortigate_pre_change_test.conf"' in html
        assert 'href="/backups/paloalto_pre_change_test.xml"' in html
        assert "IKE UP" in html
        assert "IPsec UP" in html

    def test_post_apply_renders_partial_failure_banner(
        self, client, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _FakeOrchestrator:
            def __init__(self, fgt, pa, backup_dir: Path) -> None:
                pass

            def run(self, spec: TunnelSpec, *, dry_run: bool, skip_backup: bool):
                return OrchestrationReport(
                    tunnel_name=spec.name,
                    dry_run=dry_run,
                    partial_failure=True,
                    error="Falha no commit do PA após aplicar no FGT.",
                )

        monkeypatch.setattr(
            web_module,
            "_build_vpn_drivers",
            lambda _env: (_FakeDriver("fortigate"), _FakeDriver("paloalto")),
        )
        monkeypatch.setattr(web_module, "VpnOrchestrator", _FakeOrchestrator)

        resp = client.post("/vpn", data=_make_form_data(action="apply"))
        html = resp.get_data(as_text=True)

        assert resp.status_code == 200
        assert "Falha Parcial:" in html
        assert "Falha no commit do PA" in html

    def test_post_status_handles_partial_driver_error(
        self, client, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fgt_driver = _FakeDriver(
            "fortigate",
            status=TunnelStatus(
                vendor="fortigate",
                tunnel_name="VPN_FGT_PA_LAB",
                ike_sa_up=True,
                ipsec_sa_up=True,
                raw_detail="conn=1",
            ),
        )
        pa_driver = _FakeDriver("paloalto", error=DriverError("timeout XML API"))
        monkeypatch.setattr(
            web_module, "_build_vpn_drivers", lambda _env: (fgt_driver, pa_driver)
        )

        resp = client.post("/vpn", data=_make_form_data(action="status"))
        html = resp.get_data(as_text=True)

        assert resp.status_code == 200
        assert "IKE UP" in html
        assert "timeout XML API" in html

    def test_post_unknown_action_and_invalid_integer(
        self, client, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            web_module,
            "_build_vpn_drivers",
            lambda _env: (_FakeDriver("fortigate"), _FakeDriver("paloalto")),
        )

        resp_action = client.post("/vpn", data=_make_form_data(action="apagar_tudo"))
        assert resp_action.status_code == 200
        assert "Ação desconhecida: apagar_tudo" in resp_action.get_data(as_text=True)

        resp_int = client.post(
            "/vpn", data=_make_form_data(action="dry_run", phase1_lifetime="abc")
        )
        assert resp_int.status_code == 200
        assert "Valor inteiro inválido" in resp_int.get_data(as_text=True)


class TestBackupDownloads:
    @pytest.mark.parametrize(
        "filename,content",
        [
            ("fortigate_pre_change_test.conf", b"config system global"),
            ("paloalto_pre_change_test.xml", b"<config/>"),
            ("switch_backup.json", b'{"hostname": "SW1"}'),
        ],
    )
    def test_allows_permitted_extensions(
        self, client, tmp_path: Path, filename: str, content: bytes
    ) -> None:
        (tmp_path / filename).write_bytes(content)

        resp = client.get(f"/backups/{filename}")

        assert resp.status_code == 200
        assert resp.data == content
        assert "attachment" in resp.headers.get("Content-Disposition", "")

    def test_blocks_disallowed_extension_and_traversal(
        self, client, tmp_path: Path
    ) -> None:
        (tmp_path / "segredo.env").write_text("VPN_PSK=nao-baixar", encoding="utf-8")
        (tmp_path.parent / "fora.conf").write_text("fora", encoding="utf-8")

        assert client.get("/backups/segredo.env").status_code == 404
        assert client.get("/backups/..%2Ffora.conf").status_code == 404
        assert client.get("/backups/sub/arquivo.conf").status_code == 404
