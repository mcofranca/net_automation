from __future__ import annotations

import re
from typing import Any

import pytest

from app.drivers.fortios import FortiOsVpnDriver
from app.drivers.panos import PanOsVpnDriver
from app.drivers.vpn_base import TunnelSpec, VpnCryptoProfile


def _make_spec() -> TunnelSpec:
    return TunnelSpec(
        name="VPN_FGT_PA_LAB",
        psk="PskSeguraDeTesteComMaisDe24Chars!",
        fgt_wan_ip="172.17.1.3",
        pa_wan_ip="172.17.1.99",
        fgt_local_id="fgt-ipsec.lab",
        pa_local_id="pa-ipsec.lab",
        fgt_protected_subnet="198.18.1.1/32",
        pa_protected_subnet="198.18.2.1/32",
        crypto=VpnCryptoProfile(
            ike_version=2,
            encryption="aes256",
            integrity="sha256",
            dh_group=14,
            pfs_enabled=True,
            phase1_lifetime=28800,
            phase2_lifetime=3600,
        ),
    )


def _make_fgt_cmdb_state(
    driver: FortiOsVpnDriver, spec: TunnelSpec
) -> dict[str, dict[str, Any]]:
    local_addr = f"vpn-{spec.name}-local"
    remote_addr = f"vpn-{spec.name}-remote"
    return {
        f"system/zone/{driver.vpn_zone}": {
            "results": [{"interface": [{"interface-name": spec.name}]}]
        },
        f"firewall/address/{local_addr}": {
            "results": [{"subnet": "198.18.1.1 255.255.255.255"}]
        },
        f"firewall/address/{remote_addr}": {
            "results": [{"subnet": "198.18.2.1 255.255.255.255"}]
        },
        "firewall/policy": {
            "results": [
                {
                    "name": f"{spec.name}-out",
                    "srcintf": [{"name": driver.lan_interface}],
                    "dstintf": [{"name": driver.vpn_zone}],
                    "srcaddr": [{"name": local_addr}],
                    "dstaddr": [{"name": remote_addr}],
                    "service": [{"name": "ALL"}],
                    "action": "accept",
                    "schedule": "always",
                    "nat": "disable",
                    "status": "enable",
                    "logtraffic": "all",
                },
                {
                    "name": f"{spec.name}-in",
                    "srcintf": [{"name": driver.vpn_zone}],
                    "dstintf": [{"name": driver.lan_interface}],
                    "srcaddr": [{"name": remote_addr}],
                    "dstaddr": [{"name": local_addr}],
                    "service": [{"name": "ALL"}],
                    "action": "accept",
                    "schedule": "always",
                    "nat": "disable",
                    "status": "enable",
                    "logtraffic": "all",
                },
            ]
        },
    }


class _CapturedPhase1(Exception):
    pass


class TestFortiOsDriver:
    @pytest.mark.parametrize(
        "existing_p1,expected_method",
        [(None, "POST"), ({"name": "VPN_FGT_PA_LAB"}, "PUT")],
    )
    def test_phase1_payload_uses_peertype_any_without_peerid(
        self,
        monkeypatch: pytest.MonkeyPatch,
        existing_p1: dict[str, Any] | None,
        expected_method: str,
    ) -> None:
        driver = FortiOsVpnDriver(
            host="172.17.1.3", api_token="fake-token", verify_ssl=False, timeout=10
        )
        spec = _make_spec()
        captured: dict[str, Any] = {}

        monkeypatch.setattr(driver, "_get_single", lambda _path: existing_p1)

        def _fake_request_json(
            method: str, path: str, json_body: dict[str, Any] | None = None, **_kw: Any
        ) -> None:
            captured["method"] = method
            captured["path"] = path
            captured["body"] = json_body
            raise _CapturedPhase1()

        monkeypatch.setattr(driver, "_request_json", _fake_request_json)

        with pytest.raises(_CapturedPhase1):
            driver.apply_vpn_config(spec)

        payload = captured["body"]
        assert captured["method"] == expected_method
        assert "/vpn.ipsec/phase1-interface" in captured["path"]
        assert payload["peertype"] == "any"
        assert "peerid" not in payload
        assert payload["localid"] == spec.fgt_local_id

    def test_inspect_policy_drift_returns_empty_when_compliant(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        driver = FortiOsVpnDriver(
            host="172.17.1.3", api_token="fake-token", verify_ssl=False, timeout=10
        )
        spec = _make_spec()
        state = _make_fgt_cmdb_state(driver, spec)
        monkeypatch.setattr(driver, "_fgt_cmdb", lambda _m, path: state.get(path))

        assert driver._inspect_policy_drift(spec) == []

    def test_inspect_policy_drift_detects_missing_zone_address_and_policy(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        driver = FortiOsVpnDriver(
            host="172.17.1.3", api_token="fake-token", verify_ssl=False, timeout=10
        )
        spec = _make_spec()
        state = _make_fgt_cmdb_state(driver, spec)
        state[f"system/zone/{driver.vpn_zone}"] = {"results": [{"interface": []}]}
        state.pop(f"firewall/address/vpn-{spec.name}-remote")
        state["firewall/policy"]["results"] = [
            state["firewall/policy"]["results"][0]
        ]
        monkeypatch.setattr(driver, "_fgt_cmdb", lambda _m, path: state.get(path))

        drifts = {d.field_name: d for d in driver._inspect_policy_drift(spec)}

        assert f"zone.{driver.vpn_zone}" in drifts
        assert drifts[f"address.vpn-{spec.name}-remote"].actual == "<ausente>"
        assert drifts[f"firewall_policy.{spec.name}-in"].actual == "<ausente>"

    def test_inspect_policy_drift_detects_altered_fields_and_subnet(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        driver = FortiOsVpnDriver(
            host="172.17.1.3", api_token="fake-token", verify_ssl=False, timeout=10
        )
        spec = _make_spec()
        state = _make_fgt_cmdb_state(driver, spec)
        state[f"firewall/address/vpn-{spec.name}-local"] = {
            "results": [{"subnet": "10.200.1.0 255.255.255.0"}]
        }
        pol_out = state["firewall/policy"]["results"][0]
        pol_out["action"] = "deny"
        pol_out["logtraffic"] = "utm"
        monkeypatch.setattr(driver, "_fgt_cmdb", lambda _m, path: state.get(path))

        drifts = {d.field_name: d for d in driver._inspect_policy_drift(spec)}

        assert drifts[f"address.vpn-{spec.name}-local.subnet"].expected == (
            "198.18.1.1 255.255.255.255"
        )
        assert drifts[f"firewall_policy.{spec.name}-out.action"].actual == "deny"
        assert drifts[f"firewall_policy.{spec.name}-out.logtraffic"].actual == "utm"


class _FakeHttpResponse:
    def __init__(self, text: str) -> None:
        self.text = text

    def raise_for_status(self) -> None:
        return None


class _FakePanOsSession:
    def __init__(self, rules_xml: dict[str, str], error_code: str | None = None) -> None:
        self.rules_xml = rules_xml
        self.error_code = error_code
        self.keygen_calls = 0

    def get(
        self,
        url: str,
        params: dict[str, Any] | None = None,
        verify: bool | None = None,
        timeout: int | None = None,
    ) -> _FakeHttpResponse:
        assert params is not None
        if params.get("type") == "keygen":
            self.keygen_calls += 1
            return _FakeHttpResponse(
                '<response status="success"><result><key>FAKE-KEY</key></result></response>'
            )

        if self.error_code is not None:
            return _FakeHttpResponse(
                f'<response status="error" code="{self.error_code}"><msg>erro</msg></response>'
            )

        match = re.search(r"rules/entry\[@name='([^']+)'\]", params.get("xpath", ""))
        rule_name = match.group(1) if match else ""
        entry_xml = self.rules_xml.get(rule_name)
        if entry_xml is None:
            return _FakeHttpResponse(
                '<response status="error" code="7"><msg>Object absent</msg></response>'
            )
        return _FakeHttpResponse(
            f'<response status="success"><result>{entry_xml}</result></response>'
        )


def _rule_xml(
    name: str,
    from_zone: str,
    to_zone: str,
    src: str,
    dst: str,
    action: str = "allow",
    log_start: str = "yes",
    log_end: str = "yes",
) -> str:
    return (
        f'<entry name="{name}">'
        f"<from><member>{from_zone}</member></from>"
        f"<to><member>{to_zone}</member></to>"
        f"<source><member>{src}</member></source>"
        f"<destination><member>{dst}</member></destination>"
        f"<action>{action}</action>"
        f"<log-start>{log_start}</log-start>"
        f"<log-end>{log_end}</log-end>"
        f"</entry>"
    )


def _make_pa_driver(
    rules_xml: dict[str, str], error_code: str | None = None
) -> tuple[PanOsVpnDriver, _FakePanOsSession]:
    driver = PanOsVpnDriver(
        host="172.17.1.8",
        username="admin",
        password="fake-password",
        verify_ssl=False,
        timeout=10,
    )
    session = _FakePanOsSession(rules_xml, error_code=error_code)
    driver._session = session
    driver._api_key = None
    return driver, session


class TestPanOsPolicyDrift:
    def test_inspect_security_policy_drift_empty_when_compliant(self) -> None:
        spec = _make_spec()
        probe, _ = _make_pa_driver({})
        rules = {
            f"allow-{spec.name}-in": _rule_xml(
                f"allow-{spec.name}-in",
                probe.vpn_zone,
                probe.lan_zone,
                spec.fgt_protected_subnet,
                spec.pa_protected_subnet,
            ),
            f"allow-{spec.name}-out": _rule_xml(
                f"allow-{spec.name}-out",
                probe.lan_zone,
                probe.vpn_zone,
                spec.pa_protected_subnet,
                spec.fgt_protected_subnet,
            ),
        }
        driver, session = _make_pa_driver(rules)

        assert driver._inspect_security_policy_drift(spec) == []
        assert session.keygen_calls == 1

    def test_inspect_security_policy_drift_detects_missing_and_altered_rules(
        self,
    ) -> None:
        spec = _make_spec()
        probe, _ = _make_pa_driver({})
        rules = {
            f"allow-{spec.name}-out": _rule_xml(
                f"allow-{spec.name}-out",
                probe.lan_zone,
                probe.vpn_zone,
                "10.200.2.0/24",
                spec.fgt_protected_subnet,
                action="deny",
                log_end="no",
            )
        }
        driver, _ = _make_pa_driver(rules)

        drifts = {d.field_name: d for d in driver._inspect_security_policy_drift(spec)}

        assert drifts[f"security_policy.allow-{spec.name}-in"].actual == "<ausente>"
        assert drifts[f"security_policy.allow-{spec.name}-out.source"].actual == (
            "10.200.2.0/24"
        )
        assert drifts[f"security_policy.allow-{spec.name}-out.action"].actual == "deny"
        assert drifts[f"security_policy.allow-{spec.name}-out.log-end"].actual == "no"

    def test_get_security_rule_raises_on_unexpected_panos_error(self) -> None:
        driver, _ = _make_pa_driver({}, error_code="20")

        with pytest.raises(RuntimeError, match="PAN-OS get falhou"):
            driver._get_security_rule("allow-VPN_FGT_PA_LAB-in")
