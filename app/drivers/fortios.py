"""Driver FortiOS 7.4 (REST API) para orquestração de VPN IPsec route-based."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
import urllib3

from app.drivers.vpn_base import (
    DriftItem,
    DriverError,
    FirewallVpnDriver,
    TunnelSpec,
    TunnelStatus,
    parse_tunnel_interfaces,
)
from app.vpn_config import FortiGateSettings

_ENCRYPTION_MAP = {
    "aes256": "aes256",
    "aes-256": "aes256",
    "aes-256-cbc": "aes256",
    "aes192": "aes192",
    "aes-192": "aes192",
    "aes-192-cbc": "aes192",
    "aes128": "aes128",
    "aes-128": "aes128",
    "aes-128-cbc": "aes128",
    "3des": "3des",
    "des": "des",
}

_HASH_MAP = {
    "sha256": "sha256",
    "sha384": "sha384",
    "sha512": "sha512",
    "sha1": "sha1",
    "md5": "md5",
}


def _cidr_to_ip_mask(cidr: str) -> str:
    net = ipaddress.IPv4Network(cidr, strict=True)
    return f"{net.network_address} {net.netmask}"


def _normalize_ip_mask(raw: Any) -> str:
    if isinstance(raw, list) and len(raw) == 2:
        return f"{raw[0]} {raw[1]}".strip()
    if isinstance(raw, str):
        return " ".join(raw.split())
    return ""


def _detect_localid_type(value: str) -> str:
    try:
        ipaddress.ip_address(value.strip())
        return "address"
    except ValueError:
        pass
    return "user-fqdn" if "@" in value else "fqdn"


class FortiOsVpnDriver(FirewallVpnDriver):
    """Driver para FortiGate-VM via REST API com Bearer Token."""

    vendor_name = "fortigate"

    def __init__(
        self,
        host: str,
        api_token: str,
        port: int = 443,
        verify_ssl: bool = False,
        timeout: int = 15,
        *,
        wan_interface: str = "port1",
        vdom: str = "root",
        backup_scope: str = "global",
        vpn_zone: str = "VPN-IPSEC",
        lan_interface: str = "loopback",
    ) -> None:
        self.base_url = f"https://{host}:{port}"
        self.api_token = api_token
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.wan_interface = wan_interface
        self.vdom = vdom
        self.backup_scope = backup_scope
        self.vpn_zone = vpn_zone
        self.lan_interface = lan_interface
        self._session = requests.Session()
        self._session.headers.update(
            {
                "Authorization": f"Bearer {self.api_token}",
                "Accept": "application/json",
            }
        )

        if not self.verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    @classmethod
    def from_settings(cls, settings: FortiGateSettings, **kwargs) -> FortiOsVpnDriver:
        return cls(
            host=settings.host,
            api_token=settings.api_token,
            port=settings.port,
            verify_ssl=settings.verify_ssl,
            timeout=settings.timeout,
            **kwargs,
        )

    @staticmethod
    def _obj_names(spec: TunnelSpec) -> dict[str, str]:
        if len(spec.name) > 15:
            raise DriverError(
                f"Nome '{spec.name}' excede o limite de 15 caracteres do FortiOS para phase1-interface."
            )
        return {
            "phase1": spec.name,
            "phase2": f"{spec.name}-p2"[:35],
            "comment": f"net_automation:{spec.name}",
        }

    @staticmethod
    def _map_crypto(spec: TunnelSpec) -> tuple[str, str]:
        enc_raw = spec.crypto.encryption.strip().lower()
        hash_raw = spec.crypto.integrity.strip().lower()
        enc = _ENCRYPTION_MAP.get(enc_raw)
        integrity = _HASH_MAP.get(hash_raw)
        if not enc:
            raise DriverError(f"Cifra não suportada pelo driver FortiOS: {enc_raw!r}")
        if not integrity:
            raise DriverError(f"Algoritmo de integridade não suportado no FortiOS: {hash_raw!r}")
        return f"{enc}-{integrity}", str(spec.crypto.dh_group)

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        allow_404: bool = False,
    ) -> dict[str, Any] | None:
        query = {"vdom": self.vdom}
        if params:
            query.update(params)

        try:
            resp = self._session.request(
                method=method,
                url=f"{self.base_url}{path}",
                params=query,
                json=json_body,
                verify=self.verify_ssl,
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise DriverError(f"Falha de rede na REST API do FortiGate ({method} {path}): {exc}") from exc

        if allow_404 and resp.status_code == 404:
            return None

        if resp.status_code >= 400:
            detail = resp.text[:400].strip()
            raise DriverError(
                f"HTTP {resp.status_code} no FortiGate ({method} {path}): {detail}",
                status_code=resp.status_code,
            )

        try:
            data = resp.json()
        except ValueError as exc:
            raise DriverError(f"Resposta JSON inválida do FortiGate ({path}): {exc}") from exc

        if data.get("status") == "error":
            raise DriverError(
                f"FortiGate retornou status=error em {method} {path}: {data}",
                status_code=resp.status_code,
            )
        return data

    def _get_single(self, path: str) -> dict[str, Any] | None:
        payload = self._request_json("GET", path, allow_404=True)
        if payload is None:
            return None
        results = payload.get("results")
        if isinstance(results, list):
            return results[0] if results else None
        if isinstance(results, dict):
            return results
        return None

    def _find_static_route(self, spec: TunnelSpec) -> dict[str, Any] | None:
        names = self._obj_names(spec)
        expected_dst = _cidr_to_ip_mask(spec.pa_protected_subnet)
        payload = self._request_json("GET", "/api/v2/cmdb/router/static")
        assert payload is not None
        for entry in payload.get("results") or []:
            if entry.get("comment") == names["comment"]:
                return entry
            if (
                _normalize_ip_mask(entry.get("dst")) == expected_dst
                and entry.get("device") == names["phase1"]
            ):
                return entry
        return None

    def export_backup(self, backup_dir: Path, label: str) -> Path:
        params = {"scope": self.backup_scope}
        if self.backup_scope != "global":
            params["vdom"] = self.vdom

        try:
            resp = self._session.get(
                f"{self.base_url}/api/v2/monitor/system/config/backup",
                params=params,
                verify=self.verify_ssl,
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise DriverError(f"Falha ao exportar backup do FortiGate: {exc}") from exc

        if resp.status_code >= 400:
            raise DriverError(
                f"HTTP {resp.status_code} ao exportar backup do FortiGate.",
                status_code=resp.status_code,
            )

        backup_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_path = backup_dir / f"fortigate_{label}_{ts}.conf"
        out_path.write_text(resp.text, encoding="utf-8")
        return out_path

    def inspect_vpn_drift(self, spec: TunnelSpec) -> list[DriftItem]:
        names = self._obj_names(spec)
        proposal, dhgrp = self._map_crypto(spec)
        expected_src = _cidr_to_ip_mask(spec.fgt_protected_subnet)
        expected_dst = _cidr_to_ip_mask(spec.pa_protected_subnet)
        tunnel_ifaces = parse_tunnel_interfaces(spec)
        drifts: list[DriftItem] = []

        def check(field: str, expected: str, actual: Any) -> None:
            actual_str = str(actual).strip() if actual is not None and str(actual).strip() != "" else "<ausente>"
            if actual_str != expected:
                drifts.append(
                    DriftItem(
                        vendor=self.vendor_name,
                        field_name=field,
                        expected=expected,
                        actual=actual_str,
                    )
                )

        # 1. Phase 1 (não compara psksecret em texto claro; valida apenas presença)
        p1 = self._get_single(f"/api/v2/cmdb/vpn.ipsec/phase1-interface/{names['phase1']}")
        if p1 is None:
            check(f"phase1.{names['phase1']}", "presente", None)
        else:
            actual_p1_prop = " ".join((p1.get("proposal") or "").lower().split())
            check("phase1.interface", self.wan_interface, p1.get("interface"))
            check("phase1.remote-gw", spec.pa_wan_ip, p1.get("remote-gw"))
            check("phase1.ike-version", str(spec.crypto.ike_version), p1.get("ike-version"))
            check("phase1.localid", spec.fgt_local_id, p1.get("localid"))
            check("phase1.proposal", proposal, actual_p1_prop)
            check("phase1.dhgrp", dhgrp, p1.get("dhgrp"))
            check("phase1.keylife", str(spec.crypto.phase1_lifetime), p1.get("keylife"))
            check("phase1.psksecret", "configurada", "configurada" if p1.get("psksecret") else None)

        # 1.5. Endereçamento IP da interface virtual do túnel (ip /32 + remote-ip com máscara)
        if tunnel_ifaces is not None:
            fgt_iface, pa_iface = tunnel_ifaces
            expected_tun_ip = f"{fgt_iface.ip} 255.255.255.255"
            expected_remote_ip = f"{pa_iface.ip} {pa_iface.network.netmask}"
            tun_if = self._get_single(f"/api/v2/cmdb/system/interface/{names['phase1']}")
            if tun_if is None:
                check(f"interface.{names['phase1']}", "presente", None)
            else:
                check(
                    f"interface.{names['phase1']}.ip",
                    expected_tun_ip,
                    _normalize_ip_mask(tun_if.get("ip")),
                )
                check(
                    f"interface.{names['phase1']}.remote-ip",
                    expected_remote_ip,
                    _normalize_ip_mask(tun_if.get("remote-ip")),
                )

        # 2. Phase 2
        p2 = self._get_single(f"/api/v2/cmdb/vpn.ipsec/phase2-interface/{names['phase2']}")
        expected_pfs = "enable" if spec.crypto.pfs_enabled else "disable"
        if p2 is None:
            check(f"phase2.{names['phase2']}", "presente", None)
        else:
            actual_p2_prop = " ".join((p2.get("proposal") or "").lower().split())
            check("phase2.phase1name", names["phase1"], p2.get("phase1name"))
            check("phase2.proposal", proposal, actual_p2_prop)
            check("phase2.pfs", expected_pfs, p2.get("pfs"))
            if spec.crypto.pfs_enabled:
                check("phase2.dhgrp", dhgrp, p2.get("dhgrp"))
            check("phase2.keylifeseconds", str(spec.crypto.phase2_lifetime), p2.get("keylifeseconds"))
            check("phase2.src-subnet", expected_src, _normalize_ip_mask(p2.get("src-subnet")))
            check("phase2.dst-subnet", expected_dst, _normalize_ip_mask(p2.get("dst-subnet")))

        # 3. Static Route
        rt = self._find_static_route(spec)
        if rt is None:
            check("router.static", f"{expected_dst} -> {names['phase1']}", None)
        else:
            check("router.static.dst", expected_dst, _normalize_ip_mask(rt.get("dst")))
            check("router.static.device", names["phase1"], rt.get("device"))
            check("router.static.status", "enable", rt.get("status"))
        
        drifts.extend(self._inspect_policy_drift(spec))
        return drifts

    def apply_vpn_config(self, spec: TunnelSpec) -> list[str]:
        names = self._obj_names(spec)
        proposal, dhgrp = self._map_crypto(spec)
        src_mask = _cidr_to_ip_mask(spec.fgt_protected_subnet)
        dst_mask = _cidr_to_ip_mask(spec.pa_protected_subnet)
        tunnel_ifaces = parse_tunnel_interfaces(spec)
        actions: list[str] = []

        # 1. Phase 1
        p1_payload: dict[str, Any] = {
            "name": names["phase1"],
            "type": "static",
            "interface": self.wan_interface,
            "ip-version": "4",
            "ike-version": str(spec.crypto.ike_version),
            "peertype": "any",
            "localid": spec.fgt_local_id,
            "localid-type": _detect_localid_type(spec.fgt_local_id),
            "net-device": "disable",
            "proposal": proposal,
            "dhgrp": dhgrp,
            "keylife": spec.crypto.phase1_lifetime,
            "authmethod": "psk",
            "psksecret": spec.psk,
            "remote-gw": spec.pa_wan_ip,
            "nattraversal": "disable",
            "dpd": "on-idle",
            "comments": names["comment"],
        }
        p1_existing = self._get_single(f"/api/v2/cmdb/vpn.ipsec/phase1-interface/{names['phase1']}")
        if p1_existing is None:
            self._request_json("POST", "/api/v2/cmdb/vpn.ipsec/phase1-interface", json_body=p1_payload)
            actions.append(f"Phase1 '{names['phase1']}' criada.")
        else:
            self._request_json(
                "PUT",
                f"/api/v2/cmdb/vpn.ipsec/phase1-interface/{names['phase1']}",
                json_body=p1_payload,
            )
            actions.append(f"Phase1 '{names['phase1']}' atualizada.")

        # 1.5. Interface virtual do túnel (criada automaticamente pela phase1-interface -> sempre PUT)
        if tunnel_ifaces is not None:
            fgt_iface, pa_iface = tunnel_ifaces
            tun_ip_str = f"{fgt_iface.ip} 255.255.255.255"
            remote_ip_str = f"{pa_iface.ip} {pa_iface.network.netmask}"
            self._request_json(
                "PUT",
                f"/api/v2/cmdb/system/interface/{names['phase1']}",
                json_body={
                    "ip": tun_ip_str,
                    "remote-ip": remote_ip_str,
                },
            )
            actions.append(
                f"Interface '{names['phase1']}' configurada com ip={tun_ip_str} "
                f"e remote-ip={remote_ip_str}."
            )

        # 2. Phase 2
        p2_payload: dict[str, Any] = {
            "name": names["phase2"],
            "phase1name": names["phase1"],
            "proposal": proposal,
            "pfs": "enable" if spec.crypto.pfs_enabled else "disable",
            "keylifetype": "seconds",
            "keylifeseconds": spec.crypto.phase2_lifetime,
            "auto-negotiate": "enable",
            "src-addr-type": "subnet",
            "dst-addr-type": "subnet",
            "src-subnet": src_mask,
            "dst-subnet": dst_mask,
            "comments": names["comment"],
        }
        if spec.crypto.pfs_enabled:
            p2_payload["dhgrp"] = dhgrp

        p2_existing = self._get_single(f"/api/v2/cmdb/vpn.ipsec/phase2-interface/{names['phase2']}")
        if p2_existing is None:
            self._request_json("POST", "/api/v2/cmdb/vpn.ipsec/phase2-interface", json_body=p2_payload)
            actions.append(f"Phase2 '{names['phase2']}' criada.")
        else:
            self._request_json(
                "PUT",
                f"/api/v2/cmdb/vpn.ipsec/phase2-interface/{names['phase2']}",
                json_body=p2_payload,
            )
            actions.append(f"Phase2 '{names['phase2']}' atualizada.")

        # 3. Static Route
        rt_payload: dict[str, Any] = {
            "dst": dst_mask,
            "device": names["phase1"],
            "distance": 10,
            "status": "enable",
            "comment": names["comment"],
        }

        rt_existing = self._find_static_route(spec)
        if rt_existing is None:
            self._request_json("POST", "/api/v2/cmdb/router/static", json_body=rt_payload)
            actions.append(f"Rota estática {dst_mask} -> '{names['phase1']}'criada.")
        else:
            seq_num = rt_existing.get("seq-num")
            self._request_json(
                "PUT",
                f"/api/v2/cmdb/router/static/{seq_num}",
                json_body=rt_payload,
            )
            actions.append(
                f"Rota estática (seq {seq_num}) {dst_mask} -> '{names['phase1']}'{gw_label} atualizada."
            )

        actions.append(self._ensure_vpn_zone(spec))
        actions.extend(self._ensure_firewall_policies(spec))

        return actions

    def _fgt_cmdb(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        return self._request_json(
            method.upper(),
            f"/api/v2/cmdb/{path}",
            json_body=payload,
            allow_404=(method.upper() == "GET"),
        )

    def _ensure_vpn_zone(self, spec: TunnelSpec) -> str:
        tunnel_name = spec.name
        zone_name = self.vpn_zone
        existing = self._fgt_cmdb("GET", f"system/zone/{zone_name}")

        if existing is None:
            self._fgt_cmdb(
                "POST",
                "system/zone",
                {
                    "name": zone_name,
                    "interface": [{"interface-name": tunnel_name}],
                },
            )
            return f"Zona '{zone_name}' criada com '{tunnel_name}'."

        results = existing.get("results", [])
        current_ifaces = results[0].get("interface", []) if results else []
        names = [i["interface-name"] for i in current_ifaces if "interface-name" in i]

        if tunnel_name not in names:
            names.append(tunnel_name)
            self._fgt_cmdb(
                "PUT",
                f"system/zone/{zone_name}",
                {"interface": [{"interface-name": n} for n in names]},
            )
            return f"Interface '{tunnel_name}' adicionada à zona '{zone_name}'."

        return f"Zona '{zone_name}' já contém '{tunnel_name}'."

    def _ensure_address_object(self, name: str, cidr: str) -> None:
        net = ipaddress.ip_network(cidr, strict=False)
        payload = {
            "name": name,
            "type": "ipmask",
            "subnet": f"{net.network_address} {net.netmask}",
        }
        existing = self._fgt_cmdb("GET", f"firewall/address/{name}")
        if existing is None:
            self._fgt_cmdb("POST", "firewall/address", payload)
        else:
            self._fgt_cmdb("PUT", f"firewall/address/{name}", payload)

    def _ensure_firewall_policies(self, spec: TunnelSpec) -> list[str]:
        local_addr = f"vpn-{spec.name}-local"
        remote_addr = f"vpn-{spec.name}-remote"
        self._ensure_address_object(local_addr, spec.fgt_protected_subnet)
        self._ensure_address_object(remote_addr, spec.pa_protected_subnet)

        existing_data = self._fgt_cmdb("GET", "firewall/policy") or {}
        existing_by_name = {
            p["name"]: p["policyid"]
            for p in existing_data.get("results", [])
            if "name" in p and "policyid" in p
        }

        policies = [
            (
                f"{spec.name}-out",
                self.lan_interface,
                self.vpn_zone,
                local_addr,
                remote_addr,
            ),
            (
                f"{spec.name}-in",
                self.vpn_zone,
                self.lan_interface,
                remote_addr,
                local_addr,
            ),
        ]

        results: list[str] = []
        for pol_name, src_intf, dst_intf, src_addr, dst_addr in policies:
            payload = {
                "name": pol_name,
                "srcintf": [{"name": src_intf}],
                "dstintf": [{"name": dst_intf}],
                "srcaddr": [{"name": src_addr}],
                "dstaddr": [{"name": dst_addr}],
                "action": "accept",
                "schedule": "always",
                "service": [{"name": "ALL"}],
                "nat": "disable",
                "status": "enable",
                "logtraffic": "all",
            }
            if pol_name in existing_by_name:
                pol_id = existing_by_name[pol_name]
                self._fgt_cmdb("PUT", f"firewall/policy/{pol_id}", payload)
                results.append(f"Policy '{pol_name}' atualizada.")
            else:
                self._fgt_cmdb("POST", "firewall/policy", payload)
                results.append(f"Policy '{pol_name}' criada.")

        return results

    def _inspect_policy_drift(self, spec: TunnelSpec) -> list[DriftItem]:
        drifts: list[DriftItem] = []

        # 1. Zona VPN-IPSEC contendo a interface do túnel
        zone_resp = self._fgt_cmdb("GET", f"system/zone/{self.vpn_zone}")
        if zone_resp is None or not zone_resp.get("results"):
            drifts.append(
                DriftItem(
                    vendor=self.vendor_name,
                    field_name=f"zone.{self.vpn_zone}",
                    expected=spec.name,
                    actual="<ausente>",
                )
            )
        else:
            zone_ifaces = [
                str(i.get("interface-name", "")).strip()
                for i in zone_resp["results"][0].get("interface", [])
                if isinstance(i, dict) and i.get("interface-name")
            ]
            if spec.name not in zone_ifaces:
                drifts.append(
                    DriftItem(
                        vendor=self.vendor_name,
                        field_name=f"zone.{self.vpn_zone}",
                        expected=spec.name,
                        actual=",".join(zone_ifaces) or "<ausente>",
                    )
                )

        # 2. Address objects usados nas policies
        local_addr = f"vpn-{spec.name}-local"
        remote_addr = f"vpn-{spec.name}-remote"
        for addr_name, cidr in (
            (local_addr, spec.fgt_protected_subnet),
            (remote_addr, spec.pa_protected_subnet),
        ):
            addr_resp = self._fgt_cmdb("GET", f"firewall/address/{addr_name}")
            if addr_resp is None or not addr_resp.get("results"):
                drifts.append(
                    DriftItem(
                        vendor=self.vendor_name,
                        field_name=f"address.{addr_name}",
                        expected="presente",
                        actual="<ausente>",
                    )
                )
                continue

            net = ipaddress.ip_network(cidr, strict=False)
            expected_subnet = f"{net.network_address} {net.netmask}"
            actual_subnet = " ".join(
                str(addr_resp["results"][0].get("subnet") or "").split()
            )
            if actual_subnet != expected_subnet:
                drifts.append(
                    DriftItem(
                        vendor=self.vendor_name,
                        field_name=f"address.{addr_name}.subnet",
                        expected=expected_subnet,
                        actual=actual_subnet or "<ausente>",
                    )
                )

        # 3. Policies bidirecionais
        existing_data = self._fgt_cmdb("GET", "firewall/policy") or {}
        policies_by_name = {
            p["name"]: p
            for p in existing_data.get("results", [])
            if isinstance(p, dict) and p.get("name")
        }

        expected_policies = [
            (
                f"{spec.name}-out",
                self.lan_interface,
                self.vpn_zone,
                local_addr,
                remote_addr,
            ),
            (
                f"{spec.name}-in",
                self.vpn_zone,
                self.lan_interface,
                remote_addr,
                local_addr,
            ),
        ]

        for pol_name, src_intf, dst_intf, src_addr, dst_addr in expected_policies:
            pol = policies_by_name.get(pol_name)
            if pol is None:
                drifts.append(
                    DriftItem(
                        vendor=self.vendor_name,
                        field_name=f"firewall_policy.{pol_name}",
                        expected="presente",
                        actual="<ausente>",
                    )
                )
                continue

            list_checks = [
                ("srcintf", src_intf, pol.get("srcintf")),
                ("dstintf", dst_intf, pol.get("dstintf")),
                ("srcaddr", src_addr, pol.get("srcaddr")),
                ("dstaddr", dst_addr, pol.get("dstaddr")),
                ("service", "ALL", pol.get("service")),
            ]
            for field, expected_val, raw_items in list_checks:
                actual_vals = [
                    str(i.get("name", "")).strip()
                    for i in (raw_items if isinstance(raw_items, list) else [])
                    if isinstance(i, dict) and i.get("name")
                ]
                if actual_vals != [expected_val]:
                    drifts.append(
                        DriftItem(
                            vendor=self.vendor_name,
                            field_name=f"firewall_policy.{pol_name}.{field}",
                            expected=expected_val,
                            actual=",".join(actual_vals) or "<ausente>",
                        )
                    )

            for field, expected_val in (
                ("action", "accept"),
                ("schedule", "always"),
                ("nat", "disable"),
                ("status", "enable"),
                ("logtraffic", "all"),
            ):
                actual_val = str(pol.get(field) or "").strip()
                if actual_val != expected_val:
                    drifts.append(
                        DriftItem(
                            vendor=self.vendor_name,
                            field_name=f"firewall_policy.{pol_name}.{field}",
                            expected=expected_val,
                            actual=actual_val or "<ausente>",
                        )
                    )

        return drifts

    def commit_if_needed(self) -> str:
        return "FortiGate aplica alterações diretamente em running-config (sem commit)."

    def discard_pending_changes(self) -> None:
        return None

    def get_tunnel_status(self, spec: TunnelSpec) -> TunnelStatus:
        names = self._obj_names(spec)
        payload = self._request_json("GET", "/api/v2/monitor/vpn/ipsec")
        assert payload is not None

        ike_up = False
        ipsec_up = False
        details: list[str] = []

        for entry in payload.get("results") or []:
            if entry.get("name") != names["phase1"]:
                continue
            proxyids = entry.get("proxyid") or []
            p2_states = [
                f"{p.get('p2name', '?')}={p.get('status', 'unknown')}"
                for p in proxyids
            ]
            ipsec_up = any((p.get("status") or "").lower() == "up" for p in proxyids)
            conn_count = entry.get("connection_count") or 0
            ike_up = ipsec_up or conn_count > 0 or (entry.get("status") or "").lower() == "up"
            details.append(
                f"conn={conn_count}, proxyid=[{', '.join(p2_states) or 'none'}]"
            )

        return TunnelStatus(
            vendor=self.vendor_name,
            tunnel_name=spec.name,
            ike_sa_up=ike_up,
            ipsec_sa_up=ipsec_up,
            raw_detail="; ".join(details) or "Túnel não encontrado no monitor VPN.",
        )
