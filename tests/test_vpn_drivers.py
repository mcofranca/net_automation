from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

import pytest

from app.drivers.fortios import FortiOsVpnDriver
from app.drivers.panos import PanOsVpnDriver
from app.drivers.vpn_base import DriverError, TunnelSpec, VpnCryptoProfile


def _make_spec(**overrides: object) -> TunnelSpec:
    defaults: dict[str, object] = {
        "name": "VPN_FGT_PA_LAB",
        "psk": "PskSeguraDeTesteComMaisDe24Chars!",
        "fgt_wan_ip": "172.17.1.3",
        "pa_wan_ip": "172.17.1.99",
        "fgt_local_id": "fgt-ipsec.lab",
        "pa_local_id": "pa-ipsec.lab",
        "fgt_protected_subnet": "198.18.1.1/32",
        "pa_protected_subnet": "198.18.2.1/32",
        "fgt_tunnel_ip": "169.255.1.1/30",
        "pa_tunnel_ip": "169.255.1.2/30",
        "crypto": VpnCryptoProfile(
            ike_version=2,
            encryption="aes256",
            integrity="sha256",
            dh_group=14,
            pfs_enabled=True,
            phase1_lifetime=28800,
            phase2_lifetime=3600,
        ),
    }
    defaults.update(overrides)
    return TunnelSpec(**defaults)  # type: ignore[arg-type]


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


def _make_fgt_full_singles(
    driver: FortiOsVpnDriver, spec: TunnelSpec
) -> dict[str, dict[str, Any]]:
    return {
        f"/api/v2/cmdb/vpn.ipsec/phase1-interface/{spec.name}": {
            "interface": driver.wan_interface,
            "remote-gw": spec.pa_wan_ip,
            "ike-version": str(spec.crypto.ike_version),
            "localid": spec.fgt_local_id,
            "proposal": "aes256-sha256",
            "dhgrp": str(spec.crypto.dh_group),
            "keylife": spec.crypto.phase1_lifetime,
            "psksecret": "ENC xxxx",
        },
        f"/api/v2/cmdb/system/interface/{spec.name}": {
            "ip": "169.255.1.1 255.255.255.255",
            "remote-ip": "169.255.1.2 255.255.255.252",
        },
        f"/api/v2/cmdb/vpn.ipsec/phase2-interface/{spec.name}-p2": {
            "phase1name": spec.name,
            "proposal": "aes256-sha256",
            "pfs": "enable",
            "dhgrp": str(spec.crypto.dh_group),
            "keylifeseconds": spec.crypto.phase2_lifetime,
            "src-subnet": "198.18.1.1 255.255.255.255",
            "dst-subnet": "198.18.2.1 255.255.255.255",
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

    def test_apply_configures_tunnel_interface_ip_and_route_gateway(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        driver = FortiOsVpnDriver(
            host="172.17.1.3", api_token="fake-token", verify_ssl=False, timeout=10
        )
        spec = _make_spec()
        calls: list[tuple[str, str, dict[str, Any] | None]] = []

        monkeypatch.setattr(driver, "_get_single", lambda _path: None)
        monkeypatch.setattr(driver, "_find_static_route", lambda _spec: None)
        monkeypatch.setattr(driver, "_ensure_vpn_zone", lambda _spec: "zone ok")
        monkeypatch.setattr(driver, "_ensure_firewall_policies", lambda _spec: ["pol ok"])

        def _fake_request_json(
            method: str, path: str, json_body: dict[str, Any] | None = None, **_kw: Any
        ) -> dict[str, Any]:
            calls.append((method, path, json_body))
            return {"status": "success"}

        monkeypatch.setattr(driver, "_request_json", _fake_request_json)

        driver.apply_vpn_config(spec)

        if_calls = [c for c in calls if c[1] == f"/api/v2/cmdb/system/interface/{spec.name}"]
        assert len(if_calls) == 1
        assert if_calls[0][0] == "PUT"
        assert if_calls[0][2] == {
            "ip": "169.255.1.1 255.255.255.255",
            "remote-ip": "169.255.1.2 255.255.255.252",
        }

        rt_calls = [c for c in calls if c[1] == "/api/v2/cmdb/router/static"]
        assert len(rt_calls) == 1
        assert rt_calls[0][0] == "POST"
        assert rt_calls[0][2] is not None
        assert "gateway" not in rt_calls[0][2]


    def test_apply_without_tunnel_ips_skips_interface_put_and_gateway(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        driver = FortiOsVpnDriver(
            host="172.17.1.3", api_token="fake-token", verify_ssl=False, timeout=10
        )
        spec = _make_spec(fgt_tunnel_ip="", pa_tunnel_ip="")
        calls: list[tuple[str, str, dict[str, Any] | None]] = []

        monkeypatch.setattr(driver, "_get_single", lambda _path: None)
        monkeypatch.setattr(driver, "_find_static_route", lambda _spec: None)
        monkeypatch.setattr(driver, "_ensure_vpn_zone", lambda _spec: "zone ok")
        monkeypatch.setattr(driver, "_ensure_firewall_policies", lambda _spec: ["pol ok"])
        monkeypatch.setattr(
            driver,
            "_request_json",
            lambda method, path, json_body=None, **_kw: calls.append((method, path, json_body)) or {},
        )

        driver.apply_vpn_config(spec)

        assert not any("/system/interface/" in path for _, path, _ in calls)
        rt_calls = [c for c in calls if c[1] == "/api/v2/cmdb/router/static"]
        assert len(rt_calls) == 1
        assert rt_calls[0][2] is not None
        assert "gateway" not in rt_calls[0][2]

    def test_inspect_vpn_drift_empty_when_full_state_compliant(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        driver = FortiOsVpnDriver(
            host="172.17.1.3", api_token="fake-token", verify_ssl=False, timeout=10
        )
        spec = _make_spec()
        singles = _make_fgt_full_singles(driver, spec)
        cmdb_state = _make_fgt_cmdb_state(driver, spec)

        monkeypatch.setattr(driver, "_get_single", lambda path: singles.get(path))
        monkeypatch.setattr(
            driver,
            "_find_static_route",
            lambda _spec: {
                "seq-num": 1,
                "dst": "198.18.2.1 255.255.255.255",
                "device": spec.name,
                "status": "enable",
                "gateway": "169.255.1.2",
            },
        )
        monkeypatch.setattr(driver, "_fgt_cmdb", lambda _m, path: cmdb_state.get(path))

        assert driver.inspect_vpn_drift(spec) == []

    def test_inspect_vpn_drift_detects_tunnel_ip_and_gateway_drift(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        driver = FortiOsVpnDriver(
            host="172.17.1.3", api_token="fake-token", verify_ssl=False, timeout=10
        )
        spec = _make_spec()
        singles = _make_fgt_full_singles(driver, spec)
        singles[f"/api/v2/cmdb/system/interface/{spec.name}"] = {
            "ip": "0.0.0.0 0.0.0.0",
            "remote-ip": "169.254.1.2 255.255.255.252",
        }
        cmdb_state = _make_fgt_cmdb_state(driver, spec)

        monkeypatch.setattr(driver, "_get_single", lambda path: singles.get(path))
        monkeypatch.setattr(
            driver,
            "_find_static_route",
            lambda _spec: {
                "seq-num": 1,
                "dst": "198.18.2.1 255.255.255.255",
                "device": spec.name,
                "status": "enable",
                "gateway": "0.0.0.0",
            },
        )
        monkeypatch.setattr(driver, "_fgt_cmdb", lambda _m, path: cmdb_state.get(path))

        drifts = {d.field_name: d for d in driver.inspect_vpn_drift(spec)}

        assert drifts[f"interface.{spec.name}.ip"].expected == "169.255.1.1 255.255.255.255"
        assert drifts[f"interface.{spec.name}.ip"].actual == "0.0.0.0 0.0.0.0"
        assert drifts[f"interface.{spec.name}.remote-ip"].expected == "169.255.1.2 255.255.255.252"
        assert drifts[f"interface.{spec.name}.remote-ip"].actual == "169.254.1.2 255.255.255.252"
        assert "router.static.gateway" not in drifts


    def test_fgt_cmdb_uses_request_json_and_raises_driver_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        driver = FortiOsVpnDriver(
            host="172.17.1.3", api_token="fake-token", verify_ssl=False, timeout=10
        )

        def _fail(*_args: Any, **_kwargs: Any) -> None:
            raise DriverError("HTTP 500", status_code=500)

        monkeypatch.setattr(driver, "_request_json", _fail)

        with pytest.raises(DriverError, match="HTTP 500"):
            driver._fgt_cmdb("GET", "system/zone/VPN-IPSEC")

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
    def __init__(self, text: str, status_code: int = 200) -> None:
        self.text = text
        self.status_code = status_code


class _FakePanOsSession:
    def __init__(self, rules_xml: dict[str, str], error_code: str | None = None) -> None:
        self.rules_xml = rules_xml
        self.error_code = error_code
        self.keygen_calls = 0
        self.seen_headers: list[dict[str, str]] = []

    def post(
        self,
        url: str,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        verify: bool | None = None,
        timeout: int | None = None,
    ) -> _FakeHttpResponse:
        if params and params.get("type") == "keygen":
            self.keygen_calls += 1
            return _FakeHttpResponse(
                '<response status="success"><result><key>FAKE-KEY</key></result></response>'
            )

        assert data is not None
        if headers:
            self.seen_headers.append(headers)

        if self.error_code is not None:
            return _FakeHttpResponse(
                f'<response status="error" code="{self.error_code}"><msg>erro</msg></response>'
            )

        match = re.search(r"rules/entry\[@name='([^']+)'\]", data.get("xpath", ""))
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
    driver._session = session  # type: ignore[assignment]
    driver._api_key = None
    return driver, session


def _make_pa_full_nodes(
    driver: PanOsVpnDriver,
    spec: TunnelSpec,
    *,
    tunnel_ip_xml: str = '<ip><entry name="169.255.1.2/30"/></ip>',
    nexthop_xml: str = "<nexthop><ip-address>169.255.1.1</ip-address></nexthop>",
) -> dict[str, ET.Element]:
    xp = driver._xpaths(spec)
    names = driver._obj_names(spec)
    return {
        xp["ike_profile"]: ET.fromstring(
            f'<entry name="{names["ike_profile"]}">'
            "<encryption><member>aes-256-cbc</member></encryption>"
            "<hash><member>sha256</member></hash>"
            "<dh-group><member>group14</member></dh-group>"
            f"<lifetime><seconds>{spec.crypto.phase1_lifetime}</seconds></lifetime>"
            "</entry>"
        ),
        xp["ipsec_profile"]: ET.fromstring(
            f'<entry name="{names["ipsec_profile"]}">'
            "<esp>"
            "<encryption><member>aes-256-cbc</member></encryption>"
            "<authentication><member>sha256</member></authentication>"
            "</esp>"
            "<dh-group>group14</dh-group>"
            f"<lifetime><seconds>{spec.crypto.phase2_lifetime}</seconds></lifetime>"
            "</entry>"
        ),
        xp["tunnel_unit"]: ET.fromstring(
            f'<entry name="{driver.tunnel_interface}">{tunnel_ip_xml}</entry>'
        ),
        xp["vr_interfaces"]: ET.fromstring(
            f"<interface><member>{driver.tunnel_interface}</member></interface>"
        ),
        xp["zone_layer3"]: ET.fromstring(
            f"<layer3><member>{driver.tunnel_interface}</member></layer3>"
        ),
        xp["gateway"]: ET.fromstring(
            f'<entry name="{names["gateway"]}">'
            "<authentication><pre-shared-key><key>-AQ==hash</key></pre-shared-key></authentication>"
            "<protocol>"
            f"<ikev2><ike-crypto-profile>{names['ike_profile']}</ike-crypto-profile></ikev2>"
            "<version>ikev2</version>"
            "</protocol>"
            f"<local-address><interface>{driver.wan_interface}</interface></local-address>"
            f"<peer-address><ip>{spec.fgt_wan_ip}</ip></peer-address>"
            f"<local-id><id>{spec.pa_local_id}</id></local-id>"
            f"<peer-id><id>{spec.fgt_local_id}</id></peer-id>"
            "</entry>"
        ),
        xp["ipsec_tunnel"]: ET.fromstring(
            f'<entry name="{spec.name}">'
            "<auto-key>"
            f'<ike-gateway><entry name="{names["gateway"]}"/></ike-gateway>'
            f"<ipsec-crypto-profile>{names['ipsec_profile']}</ipsec-crypto-profile>"
            "<proxy-id>"
            f'<entry name="{names["proxy_id"]}">'
            f"<local>{spec.pa_protected_subnet}</local>"
            f"<remote>{spec.fgt_protected_subnet}</remote>"
            "</entry>"
            "</proxy-id>"
            "</auto-key>"
            f"<tunnel-interface>{driver.tunnel_interface}</tunnel-interface>"
            "</entry>"
        ),
        xp["static_route"]: ET.fromstring(
            f'<entry name="{names["route"]}">'
            f"<destination>{spec.fgt_protected_subnet}</destination>"
            f"<interface>{driver.tunnel_interface}</interface>"
            f"{nexthop_xml}"
            "</entry>"
        ),
    }


class TestPanOsDriverTunnelIp:
    def test_apply_configures_tunnel_ip_and_route_nexthop(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        driver, _ = _make_pa_driver({})
        spec = _make_spec()
        xp = driver._xpaths(spec)
        edited: dict[str, ET.Element] = {}

        monkeypatch.setattr(driver, "_edit_xpath", lambda path, el: edited.__setitem__(path, el))
        monkeypatch.setattr(driver, "_set_xpath", lambda _path, _el: None)

        driver.apply_vpn_config(spec)

        tun_el = edited[xp["tunnel_unit"]]
        ip_entries = [e.attrib.get("name") for e in tun_el.findall("./ip/entry")]
        assert ip_entries == ["169.255.1.2/30"]

        rt_el = edited[xp["static_route"]]
        assert rt_el.findtext("./nexthop/ip-address") == "169.255.1.1"

    def test_apply_without_tunnel_ips_omits_ip_and_nexthop(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        driver, _ = _make_pa_driver({})
        spec = _make_spec(fgt_tunnel_ip="", pa_tunnel_ip="")
        xp = driver._xpaths(spec)
        edited: dict[str, ET.Element] = {}

        monkeypatch.setattr(driver, "_edit_xpath", lambda path, el: edited.__setitem__(path, el))
        monkeypatch.setattr(driver, "_set_xpath", lambda _path, _el: None)

        driver.apply_vpn_config(spec)

        assert edited[xp["tunnel_unit"]].find("./ip") is None
        assert edited[xp["static_route"]].find("./nexthop") is None

    def test_inspect_vpn_drift_empty_when_full_state_compliant(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        driver, _ = _make_pa_driver({})
        spec = _make_spec()
        nodes = _make_pa_full_nodes(driver, spec)

        monkeypatch.setattr(driver, "_show_node", lambda path: nodes.get(path))
        monkeypatch.setattr(driver, "_inspect_security_policy_drift", lambda _spec: [])

        assert driver.inspect_vpn_drift(spec) == []

    def test_inspect_vpn_drift_detects_missing_and_wrong_tunnel_ip_and_nexthop(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        driver, _ = _make_pa_driver({})
        spec = _make_spec()
        nodes_missing = _make_pa_full_nodes(
            driver, spec, tunnel_ip_xml="", nexthop_xml=""
        )
        monkeypatch.setattr(driver, "_show_node", lambda path: nodes_missing.get(path))
        monkeypatch.setattr(driver, "_inspect_security_policy_drift", lambda _spec: [])

        drifts_missing = {d.field_name: d for d in driver.inspect_vpn_drift(spec)}
        assert drifts_missing[f"interface.{driver.tunnel_interface}.ip"].expected == "169.255.1.2/30"
        assert drifts_missing[f"interface.{driver.tunnel_interface}.ip"].actual == "<ausente>"
        assert drifts_missing["static_route.nexthop"].expected == "169.255.1.1"
        assert drifts_missing["static_route.nexthop"].actual == "<ausente>"

        nodes_wrong = _make_pa_full_nodes(
            driver,
            spec,
            tunnel_ip_xml='<ip><entry name="169.254.1.2/30"/></ip>',
            nexthop_xml="<nexthop><ip-address>169.254.1.1</ip-address></nexthop>",
        )
        monkeypatch.setattr(driver, "_show_node", lambda path: nodes_wrong.get(path))

        drifts_wrong = {d.field_name: d for d in driver.inspect_vpn_drift(spec)}
        assert drifts_wrong[f"interface.{driver.tunnel_interface}.ip"].actual == "169.254.1.2/30"
        assert drifts_wrong["static_route.nexthop"].actual == "169.254.1.1"

    def test_inspect_vpn_drift_treats_discard_nexthop_as_missing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        driver, _ = _make_pa_driver({})
        spec = _make_spec()
        nodes = _make_pa_full_nodes(
            driver, spec, nexthop_xml="<nexthop><discard/></nexthop>"
        )
        monkeypatch.setattr(driver, "_show_node", lambda path: nodes.get(path))
        monkeypatch.setattr(driver, "_inspect_security_policy_drift", lambda _spec: [])

        drifts = {d.field_name: d for d in driver.inspect_vpn_drift(spec)}
        assert drifts["static_route.nexthop"].expected == "169.255.1.1"
        assert drifts["static_route.nexthop"].actual == "<ausente>"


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
        assert all(h.get("X-PAN-KEY") == "FAKE-KEY" for h in session.seen_headers)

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

    def test_get_security_rule_raises_driver_error_on_unexpected_panos_error(
        self,
    ) -> None:
        driver, _ = _make_pa_driver({}, error_code="20")

        with pytest.raises(DriverError, match="PAN-OS XML API retornou erro"):
            driver._get_security_rule("allow-VPN_FGT_PA_LAB-in")
