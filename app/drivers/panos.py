"""Driver PAN-OS (XML API) para orquestração de VPN IPsec route-based."""

from __future__ import annotations

import ipaddress
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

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
from app.vpn_config import PaloAltoSettings

_ENCRYPTION_MAP = {
    "aes256": "aes-256-cbc",
    "aes-256": "aes-256-cbc",
    "aes-256-cbc": "aes-256-cbc",
    "aes192": "aes-192-cbc",
    "aes-192": "aes-192-cbc",
    "aes-192-cbc": "aes-192-cbc",
    "aes128": "aes-128-cbc",
    "aes-128": "aes-128-cbc",
    "aes-128-cbc": "aes-128-cbc",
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


def _xpath_literal(value: str) -> str:
    """Escapa uma string para uso seguro como literal XPath."""
    if "'" not in value:
        return f"'{value}'"
    parts = value.split("'")
    tokens = []
    for idx, part in enumerate(parts):
        if part:
            tokens.append(f"'{part}'")
        if idx < len(parts) - 1:
            tokens.append('"\'"')
    return f"concat({', '.join(tokens)})"


def _detect_id_type(value: str) -> str:
    try:
        ipaddress.ip_address(value.strip())
        return "ipaddr"
    except ValueError:
        pass
    return "ufqdn" if "@" in value else "fqdn"


def _extract_msg(root: ET.Element) -> str:
    lines = [el.text.strip() for el in root.findall(".//msg/line") if el.text]
    if lines:
        return " | ".join(lines)
    msg = root.findtext(".//msg")
    return msg.strip() if msg else "Erro não especificado pela XML API do PAN-OS."


def _to_xml(element: ET.Element) -> str:
    return ET.tostring(element, encoding="unicode")


class PanOsVpnDriver(FirewallVpnDriver):
    """Driver transacional para Palo Alto VM-Series via XML API."""

    vendor_name = "paloalto"

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 443,
        verify_ssl: bool = False,
        timeout: int = 20,
        *,
        device_name: str = "localhost.localdomain",
        vsys: str = "vsys1",
        wan_interface: str = "ethernet1/1",
        tunnel_interface: str = "tunnel.1",
        virtual_router: str = "default",
        vpn_zone: str = "VPN-IPSEC",
        lan_zone: str = "LAN",
        commit_timeout: int = 300,
        poll_interval: float = 3.0,
    ) -> None:
        self.base_url = f"https://{host}:{port}/api/"
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.device_name = device_name
        self.vsys = vsys
        self.wan_interface = wan_interface
        self.tunnel_interface = tunnel_interface
        self.virtual_router = virtual_router
        self.vpn_zone = vpn_zone
        self.commit_timeout = commit_timeout
        self.poll_interval = poll_interval
        self.lan_zone = lan_zone
        self._session = requests.Session()
        self._api_key: str | None = None
        self._dirty = False

        if not self.verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    @classmethod
    def from_settings(cls, settings: PaloAltoSettings, **kwargs) -> PanOsVpnDriver:
        return cls(
            host=settings.host,
            username=settings.username,
            password=settings.password,
            port=settings.port,
            verify_ssl=settings.verify_ssl,
            timeout=settings.timeout,
            **kwargs,
        )

    @property
    def _dev_xpath(self) -> str:
        return f"/config/devices/entry[@name={_xpath_literal(self.device_name)}]"

    @staticmethod
    def _obj_names(spec: TunnelSpec) -> dict[str, str]:
        return {
            "ike_profile": f"ike-{spec.name}"[:31],
            "ipsec_profile": f"ipsec-{spec.name}"[:31],
            "gateway": f"gw-{spec.name}"[:63],
            "proxy_id": f"pid-{spec.name}"[:31],
            "route": f"rt-{spec.name}"[:63],
        }

    @staticmethod
    def _map_crypto(spec: TunnelSpec) -> tuple[str, str, str, str]:
        enc_raw = spec.crypto.encryption.strip().lower()
        hash_raw = spec.crypto.integrity.strip().lower()
        enc = _ENCRYPTION_MAP.get(enc_raw)
        integrity = _HASH_MAP.get(hash_raw)
        if not enc:
            raise DriverError(f"Cifra não suportada pelo driver PAN-OS: {enc_raw!r}")
        if not integrity:
            raise DriverError(f"Algoritmo de integridade não suportado no PAN-OS: {hash_raw!r}")
        ike_dh = f"group{spec.crypto.dh_group}"
        ipsec_dh = ike_dh if spec.crypto.pfs_enabled else "no-pfs"
        return enc, integrity, ike_dh, ipsec_dh

    def _ensure_api_key(self) -> str:
        if self._api_key:
            return self._api_key
        try:
            resp = self._session.post(
                self.base_url,
                params={"type": "keygen"},
                data={"user": self.username, "password": self.password},
                verify=self.verify_ssl,
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise DriverError(f"Falha de rede no keygen PAN-OS: {exc}") from exc

        if resp.status_code >= 400:
            raise DriverError(
                f"HTTP {resp.status_code} ao gerar API key no PAN-OS.",
                status_code=resp.status_code,
            )

        try:
            root = ET.fromstring(resp.text)
        except ET.ParseError as exc:
            raise DriverError(f"Resposta XML inválida no keygen PAN-OS: {exc}") from exc

        if root.attrib.get("status") != "success":
            raise DriverError(f"Keygen PAN-OS recusado: {_extract_msg(root)}")

        key = root.findtext("./result/key")
        if not key:
            raise DriverError("Keygen PAN-OS retornou sucesso sem elemento <key>.")
        self._api_key = key.strip()
        return self._api_key

    def _post_xml(
        self,
        *,
        data: dict[str, str],
        params: dict[str, str] | None = None,
        allow_missing: bool = False,
    ) -> ET.Element | None:
        key = self._ensure_api_key()
        try:
            resp = self._session.post(
                self.base_url,
                params=params,
                data=data,
                headers={"X-PAN-KEY": key},
                verify=self.verify_ssl,
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise DriverError(f"Falha de rede na XML API do PAN-OS: {exc}") from exc

        if resp.status_code >= 400:
            raise DriverError(
                f"HTTP {resp.status_code} na XML API do PAN-OS.",
                status_code=resp.status_code,
            )

        try:
            root = ET.fromstring(resp.text)
        except ET.ParseError as exc:
            raise DriverError(f"Resposta XML inválida do PAN-OS: {exc}") from exc

        status = root.attrib.get("status")
        code = root.attrib.get("code")
        if allow_missing and code == "7":
            return None
        if status == "success":
            return root

        msg = _extract_msg(root)
        if allow_missing and "no such node" in msg.lower():
            return None
        raise DriverError(f"PAN-OS XML API retornou erro (code={code}): {msg}")

    def _show_node(self, xpath: str) -> ET.Element | None:
        root = self._post_xml(
            data={"type": "config", "action": "show", "xpath": xpath},
            allow_missing=True,
        )
        if root is None:
            return None
        result = root.find("./result")
        if result is None:
            return None
        return result.find("./*")

    def _edit_xpath(self, xpath: str, element: ET.Element) -> None:
        self._post_xml(
            data={
                "type": "config",
                "action": "edit",
                "xpath": xpath,
                "element": _to_xml(element),
            }
        )

    def _set_xpath(self, xpath: str, element: ET.Element) -> None:
        self._post_xml(
            data={
                "type": "config",
                "action": "set",
                "xpath": xpath,
                "element": _to_xml(element),
            }
        )

    def _security_rule_xpath(self, rule_name: str) -> str:
        return (
            f"{self._dev_xpath}"
            f"/vsys/entry[@name={_xpath_literal(self.vsys)}]"
            f"/rulebase/security/rules/entry[@name={_xpath_literal(rule_name)}]"
        )

    def _xpaths(self, spec: TunnelSpec) -> dict[str, str]:
        names = self._obj_names(spec)
        base = self._dev_xpath
        vr = f"{base}/network/virtual-router/entry[@name={_xpath_literal(self.virtual_router)}]"
        return {
            "ike_profile": f"{base}/network/ike/crypto-profiles/ike-crypto-profiles/entry[@name={_xpath_literal(names['ike_profile'])}]",
            "ipsec_profile": f"{base}/network/ike/crypto-profiles/ipsec-crypto-profiles/entry[@name={_xpath_literal(names['ipsec_profile'])}]",
            "tunnel_unit": f"{base}/network/interface/tunnel/units/entry[@name={_xpath_literal(self.tunnel_interface)}]",
            "vr_interfaces": f"{vr}/interface",
            "zone_layer3": f"{base}/vsys/entry[@name={_xpath_literal(self.vsys)}]/zone/entry[@name={_xpath_literal(self.vpn_zone)}]/network/layer3",
            "gateway": f"{base}/network/ike/gateway/entry[@name={_xpath_literal(names['gateway'])}]",
            "ipsec_tunnel": f"{base}/network/tunnel/ipsec/entry[@name={_xpath_literal(spec.name)}]",
            "static_route": f"{vr}/routing-table/ip/static-route/entry[@name={_xpath_literal(names['route'])}]",
        }

    def export_backup(self, backup_dir: Path, label: str) -> Path:
        key = self._ensure_api_key()
        try:
            resp = self._session.post(
                self.base_url,
                params={"type": "export", "category": "configuration"},
                headers={"X-PAN-KEY": key},
                verify=self.verify_ssl,
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise DriverError(f"Falha ao exportar backup do PAN-OS: {exc}") from exc

        if resp.status_code >= 400:
            raise DriverError(
                f"HTTP {resp.status_code} ao exportar backup do PAN-OS.",
                status_code=resp.status_code,
            )

        try:
            root = ET.fromstring(resp.text)
        except ET.ParseError as exc:
            raise DriverError(f"Backup XML inválido retornado pelo PAN-OS: {exc}") from exc

        if root.tag == "response" and root.attrib.get("status") == "error":
            raise DriverError(f"Export de configuração PAN-OS falhou: {_extract_msg(root)}")

        backup_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_path = backup_dir / f"paloalto_{label}_{ts}.xml"
        out_path.write_text(resp.text, encoding="utf-8")
        return out_path

    def inspect_vpn_drift(self, spec: TunnelSpec) -> list[DriftItem]:
        enc, integrity, ike_dh, ipsec_dh = self._map_crypto(spec)
        names = self._obj_names(spec)
        xp = self._xpaths(spec)
        tunnel_ifaces = parse_tunnel_interfaces(spec)
        drifts: list[DriftItem] = []

        def check(field: str, expected: str, actual: str | None) -> None:
            actual_str = actual.strip() if actual is not None and actual.strip() != "" else "<ausente>"
            if actual_str != expected:
                drifts.append(
                    DriftItem(
                        vendor=self.vendor_name,
                        field_name=field,
                        expected=expected,
                        actual=actual_str,
                    )
                )

        # 1. IKE Crypto Profile
        ike_node = self._show_node(xp["ike_profile"])
        if ike_node is None:
            check(f"ike_crypto_profile.{names['ike_profile']}", "presente", None)
        else:
            check("ike_crypto.encryption", enc, ",".join(e.text.strip() for e in ike_node.findall("./encryption/member") if e.text))
            check("ike_crypto.hash", integrity, ",".join(e.text.strip() for e in ike_node.findall("./hash/member") if e.text))
            check("ike_crypto.dh_group", ike_dh, ",".join(e.text.strip() for e in ike_node.findall("./dh-group/member") if e.text))
            check("ike_crypto.lifetime", str(spec.crypto.phase1_lifetime), ike_node.findtext("./lifetime/seconds"))

        # 2. IPsec Crypto Profile
        ipsec_node = self._show_node(xp["ipsec_profile"])
        if ipsec_node is None:
            check(f"ipsec_crypto_profile.{names['ipsec_profile']}", "presente", None)
        else:
            check("ipsec_crypto.encryption", enc, ",".join(e.text.strip() for e in ipsec_node.findall("./esp/encryption/member") if e.text))
            check("ipsec_crypto.authentication", integrity, ",".join(e.text.strip() for e in ipsec_node.findall("./esp/authentication/member") if e.text))
            check("ipsec_crypto.dh_group", ipsec_dh, ipsec_node.findtext("./dh-group"))
            check("ipsec_crypto.lifetime", str(spec.crypto.phase2_lifetime), ipsec_node.findtext("./lifetime/seconds"))

        # 3. Interface de túnel + IP (quando configurado) + membros VR e Zone
        tun_unit = self._show_node(xp["tunnel_unit"])
        check(f"interface.{self.tunnel_interface}", "presente", "presente" if tun_unit is not None else None)
        if tun_unit is not None and tunnel_ifaces is not None:
            _, pa_iface = tunnel_ifaces
            actual_ips = [
                e.attrib.get("name", "").strip()
                for e in tun_unit.findall("./ip/entry")
                if e.attrib.get("name", "").strip()
            ]
            check(
                f"interface.{self.tunnel_interface}.ip",
                str(pa_iface),
                ",".join(actual_ips) if actual_ips else None,
            )

        vr_if = self._show_node(xp["vr_interfaces"])
        vr_members = {e.text.strip() for e in vr_if.findall("./member") if e.text} if vr_if is not None else set()
        check(f"virtual_router.{self.virtual_router}.member", self.tunnel_interface, self.tunnel_interface if self.tunnel_interface in vr_members else None)

        zone_l3 = self._show_node(xp["zone_layer3"])
        zone_members = {e.text.strip() for e in zone_l3.findall("./member") if e.text} if zone_l3 is not None else set()
        check(f"zone.{self.vpn_zone}.member", self.tunnel_interface, self.tunnel_interface if self.tunnel_interface in zone_members else None)

        # 4. IKE Gateway (não compara PSK cifrada em texto claro; apenas presença)
        gw_node = self._show_node(xp["gateway"])
        if gw_node is None:
            check(f"ike_gateway.{names['gateway']}", "presente", None)
        else:
            check("ike_gateway.version", "ikev2", gw_node.findtext("./protocol/version"))
            check("ike_gateway.ike_crypto_profile", names["ike_profile"], gw_node.findtext("./protocol/ikev2/ike-crypto-profile"))
            check("ike_gateway.local_interface", self.wan_interface, gw_node.findtext("./local-address/interface"))
            check("ike_gateway.peer_ip", spec.fgt_wan_ip, gw_node.findtext("./peer-address/ip"))
            check("ike_gateway.local_id", spec.pa_local_id, gw_node.findtext("./local-id/id"))
            check("ike_gateway.peer_id", spec.fgt_local_id, gw_node.findtext("./peer-id/id"))
            psk_val = gw_node.findtext("./authentication/pre-shared-key/key")
            check("ike_gateway.psk", "configurada", "configurada" if psk_val else None)

        # 5. IPsec Tunnel + Proxy ID
        tun_node = self._show_node(xp["ipsec_tunnel"])
        if tun_node is None:
            check(f"ipsec_tunnel.{spec.name}", "presente", None)
        else:
            gw_ref = tun_node.find("./auto-key/ike-gateway/entry")
            check("ipsec_tunnel.ike_gateway", names["gateway"], gw_ref.attrib.get("name") if gw_ref is not None else None)
            check("ipsec_tunnel.ipsec_crypto_profile", names["ipsec_profile"], tun_node.findtext("./auto-key/ipsec-crypto-profile"))
            check("ipsec_tunnel.tunnel_interface", self.tunnel_interface, tun_node.findtext("./tunnel-interface"))
            pid_node = tun_node.find(f"./auto-key/proxy-id/entry[@name={_xpath_literal(names['proxy_id'])}]")
            if pid_node is None:
                check(f"ipsec_tunnel.proxy_id.{names['proxy_id']}", "presente", None)
            else:
                check("ipsec_tunnel.proxy_id.local", spec.pa_protected_subnet, pid_node.findtext("./local"))
                check("ipsec_tunnel.proxy_id.remote", spec.fgt_protected_subnet, pid_node.findtext("./remote"))

        # 6. Static Route (+ next-hop quando IP de túnel estiver configurado)
        rt_node = self._show_node(xp["static_route"])
        if rt_node is None:
            check(f"static_route.{names['route']}", "presente", None)
        else:
            check("static_route.destination", spec.fgt_protected_subnet, rt_node.findtext("./destination"))
            check("static_route.interface", self.tunnel_interface, rt_node.findtext("./interface"))
            if tunnel_ifaces is not None:
                fgt_iface, _ = tunnel_ifaces
                check("static_route.nexthop", str(fgt_iface.ip), rt_node.findtext("./nexthop/ip-address"))

        drifts.extend(self._inspect_security_policy_drift(spec))

        return drifts

    def apply_vpn_config(self, spec: TunnelSpec) -> list[str]:
        enc, integrity, ike_dh, ipsec_dh = self._map_crypto(spec)
        names = self._obj_names(spec)
        xp = self._xpaths(spec)
        tunnel_ifaces = parse_tunnel_interfaces(spec)
        actions: list[str] = []

        self._dirty = True

        # 1. IKE Crypto Profile
        ike_el = ET.Element("entry", {"name": names["ike_profile"]})
        ET.SubElement(ET.SubElement(ike_el, "hash"), "member").text = integrity
        ET.SubElement(ET.SubElement(ike_el, "dh-group"), "member").text = ike_dh
        ET.SubElement(ET.SubElement(ike_el, "encryption"), "member").text = enc
        ET.SubElement(ET.SubElement(ike_el, "lifetime"), "seconds").text = str(spec.crypto.phase1_lifetime)
        self._edit_xpath(xp["ike_profile"], ike_el)
        actions.append(f"IKE crypto profile '{names['ike_profile']}' aplicado (candidate).")

        # 2. IPsec Crypto Profile
        ipsec_el = ET.Element("entry", {"name": names["ipsec_profile"]})
        esp_el = ET.SubElement(ipsec_el, "esp")
        ET.SubElement(ET.SubElement(esp_el, "encryption"), "member").text = enc
        ET.SubElement(ET.SubElement(esp_el, "authentication"), "member").text = integrity
        ET.SubElement(ipsec_el, "dh-group").text = ipsec_dh
        ET.SubElement(ET.SubElement(ipsec_el, "lifetime"), "seconds").text = str(spec.crypto.phase2_lifetime)
        self._edit_xpath(xp["ipsec_profile"], ipsec_el)
        actions.append(f"IPsec crypto profile '{names['ipsec_profile']}' aplicado (candidate).")

        # 3. Tunnel interface (com IPv4/CIDR quando configurado, ou unnumbered)
        tun_unit_el = ET.Element("entry", {"name": self.tunnel_interface})
        ip_label = ""
        if tunnel_ifaces is not None:
            _, pa_iface = tunnel_ifaces
            ip_el = ET.SubElement(tun_unit_el, "ip")
            ET.SubElement(ip_el, "entry", {"name": str(pa_iface)})
            ip_label = f" com IP {pa_iface}"
        ET.SubElement(tun_unit_el, "comment").text = f"net_automation:{spec.name}"
        self._edit_xpath(xp["tunnel_unit"], tun_unit_el)
        actions.append(f"Interface '{self.tunnel_interface}' garantida{ip_label} (candidate).")

        # 4. Vincula tunnel.1 ao virtual router e à zona (ação aditiva 'set')
        vr_member = ET.Element("member")
        vr_member.text = self.tunnel_interface
        self._set_xpath(xp["vr_interfaces"], vr_member)
        actions.append(f"'{self.tunnel_interface}' vinculada ao VR '{self.virtual_router}'.")

        zone_member = ET.Element("member")
        zone_member.text = self.tunnel_interface
        self._set_xpath(xp["zone_layer3"], zone_member)
        actions.append(f"'{self.tunnel_interface}' vinculada à zona '{self.vpn_zone}'.")

        # 5. IKE Gateway (IKEv2 + PSK + IDs; omite local-address/ip para suportar objeto 'net1')
        gw_el = ET.Element("entry", {"name": names["gateway"]})
        auth_el = ET.SubElement(gw_el, "authentication")
        ET.SubElement(ET.SubElement(auth_el, "pre-shared-key"), "key").text = spec.psk
        proto_el = ET.SubElement(gw_el, "protocol")
        ikev2_el = ET.SubElement(proto_el, "ikev2")
        ET.SubElement(ET.SubElement(ikev2_el, "dpd"), "enable").text = "yes"
        ET.SubElement(ikev2_el, "ike-crypto-profile").text = names["ike_profile"]
        ET.SubElement(proto_el, "version").text = "ikev2"
        ET.SubElement(ET.SubElement(gw_el, "local-address"), "interface").text = self.wan_interface
        ET.SubElement(ET.SubElement(gw_el, "peer-address"), "ip").text = spec.fgt_wan_ip
        local_id_el = ET.SubElement(gw_el, "local-id")
        ET.SubElement(local_id_el, "type").text = _detect_id_type(spec.pa_local_id)
        ET.SubElement(local_id_el, "id").text = spec.pa_local_id
        peer_id_el = ET.SubElement(gw_el, "peer-id")
        ET.SubElement(peer_id_el, "type").text = _detect_id_type(spec.fgt_local_id)
        ET.SubElement(peer_id_el, "id").text = spec.fgt_local_id
        ET.SubElement(gw_el, "comment").text = f"net_automation:{spec.name}"
        self._edit_xpath(xp["gateway"], gw_el)
        actions.append(f"IKE gateway '{names['gateway']}' aplicado (candidate).")

        # 6. IPsec Tunnel com Proxy ID simétrico
        ipsec_tun_el = ET.Element("entry", {"name": spec.name})
        ak_el = ET.SubElement(ipsec_tun_el, "auto-key")
        ET.SubElement(ET.SubElement(ak_el, "ike-gateway"), "entry", {"name": names["gateway"]})
        ET.SubElement(ak_el, "ipsec-crypto-profile").text = names["ipsec_profile"]
        pid_el = ET.SubElement(ET.SubElement(ak_el, "proxy-id"), "entry", {"name": names["proxy_id"]})
        ET.SubElement(pid_el, "local").text = spec.pa_protected_subnet
        ET.SubElement(pid_el, "remote").text = spec.fgt_protected_subnet
        ET.SubElement(ET.SubElement(pid_el, "protocol"), "any")
        ET.SubElement(ipsec_tun_el, "tunnel-interface").text = self.tunnel_interface
        ET.SubElement(ET.SubElement(ipsec_tun_el, "tunnel-monitor"), "enable").text = "no"
        ET.SubElement(ipsec_tun_el, "comment").text = f"net_automation:{spec.name}"
        self._edit_xpath(xp["ipsec_tunnel"], ipsec_tun_el)
        actions.append(f"IPsec tunnel '{spec.name}' aplicado (candidate).")

        # 7. Rota estática para a sub-rede protegida do FortiGate (+ next-hop quando configurado)
        rt_el = ET.Element("entry", {"name": names["route"]})
        ET.SubElement(rt_el, "destination").text = spec.fgt_protected_subnet
        ET.SubElement(rt_el, "interface").text = self.tunnel_interface
        nh_label = ""
        if tunnel_ifaces is not None:
            fgt_iface, _ = tunnel_ifaces
            nh_el = ET.SubElement(rt_el, "nexthop")
            ET.SubElement(nh_el, "ip-address").text = str(fgt_iface.ip)
            nh_label = f" (next-hop {fgt_iface.ip})"
        ET.SubElement(rt_el, "metric").text = "10"
        self._edit_xpath(xp["static_route"], rt_el)
        actions.append(
            f"Rota estática '{names['route']}' -> {spec.fgt_protected_subnet}{nh_label} aplicada (candidate)."
        )

        actions.extend(self._ensure_security_policies(spec))

        return actions

    def _ensure_security_policies(self, spec: TunnelSpec) -> list[str]:
        rules = [
            (
                f"allow-{spec.name}-in",
                self.vpn_zone,
                self.lan_zone,
                spec.fgt_protected_subnet,
                spec.pa_protected_subnet,
            ),
            (
                f"allow-{spec.name}-out",
                self.lan_zone,
                self.vpn_zone,
                spec.pa_protected_subnet,
                spec.fgt_protected_subnet,
            ),
        ]

        results: list[str] = []
        for rule_name, from_zone, to_zone, src_cidr, dst_cidr in rules:
            xpath = self._security_rule_xpath(rule_name)
            rule_el = ET.Element("entry", {"name": rule_name})
            ET.SubElement(ET.SubElement(rule_el, "from"), "member").text = from_zone
            ET.SubElement(ET.SubElement(rule_el, "to"), "member").text = to_zone
            ET.SubElement(ET.SubElement(rule_el, "source"), "member").text = src_cidr
            ET.SubElement(ET.SubElement(rule_el, "destination"), "member").text = dst_cidr
            ET.SubElement(ET.SubElement(rule_el, "source-user"), "member").text = "any"
            ET.SubElement(ET.SubElement(rule_el, "category"), "member").text = "any"
            ET.SubElement(ET.SubElement(rule_el, "application"), "member").text = "any"
            ET.SubElement(ET.SubElement(rule_el, "service"), "member").text = "any"
            ET.SubElement(ET.SubElement(rule_el, "hip-profiles"), "member").text = "any"
            ET.SubElement(rule_el, "action").text = "allow"
            ET.SubElement(rule_el, "log-start").text = "yes"
            ET.SubElement(rule_el, "log-end").text = "yes"

            self._edit_xpath(xpath, rule_el)
            results.append(f"Security policy '{rule_name}' aplicada (candidate).")

        return results

    def _get_security_rule(self, rule_name: str) -> ET.Element | None:
        return self._show_node(self._security_rule_xpath(rule_name))

    def _inspect_security_policy_drift(self, spec: TunnelSpec) -> list[DriftItem]:
        expected_rules = [
            (
                f"allow-{spec.name}-in",
                self.vpn_zone,
                self.lan_zone,
                spec.fgt_protected_subnet,
                spec.pa_protected_subnet,
            ),
            (
                f"allow-{spec.name}-out",
                self.lan_zone,
                self.vpn_zone,
                spec.pa_protected_subnet,
                spec.fgt_protected_subnet,
            ),
        ]

        drifts: list[DriftItem] = []
        for rule_name, from_zone, to_zone, src_cidr, dst_cidr in expected_rules:
            entry = self._get_security_rule(rule_name)
            if entry is None:
                drifts.append(
                    DriftItem(
                        vendor=self.vendor_name,
                        field_name=f"security_policy.{rule_name}",
                        expected="presente",
                        actual="<ausente>",
                    )
                )
                continue

            member_checks = [
                ("from", from_zone, [(m.text or "").strip() for m in entry.findall("./from/member")]),
                ("to", to_zone, [(m.text or "").strip() for m in entry.findall("./to/member")]),
                ("source", src_cidr, [(m.text or "").strip() for m in entry.findall("./source/member")]),
                (
                    "destination",
                    dst_cidr,
                    [(m.text or "").strip() for m in entry.findall("./destination/member")],
                ),
            ]
            for field, expected_val, actual_vals in member_checks:
                if actual_vals != [expected_val]:
                    actual_str = ",".join(v for v in actual_vals if v) or "<ausente>"
                    drifts.append(
                        DriftItem(
                            vendor=self.vendor_name,
                            field_name=f"security_policy.{rule_name}.{field}",
                            expected=expected_val,
                            actual=actual_str,
                        )
                    )

            for tag, expected_val in (
                ("action", "allow"),
                ("log-start", "yes"),
                ("log-end", "yes"),
            ):
                actual_val = (entry.findtext(tag) or "").strip()
                if actual_val != expected_val:
                    drifts.append(
                        DriftItem(
                            vendor=self.vendor_name,
                            field_name=f"security_policy.{rule_name}.{tag}",
                            expected=expected_val,
                            actual=actual_val or "<ausente>",
                        )
                    )

        return drifts

    def commit_if_needed(self) -> str:
        if not self._dirty:
            return "Sem alterações pendentes no Palo Alto."

        root = self._post_xml(data={"type": "commit", "cmd": "<commit></commit>"})
        assert root is not None
        job_id = root.findtext("./result/job")
        if not job_id:
            self._dirty = False
            return _extract_msg(root)

        deadline = time.monotonic() + self.commit_timeout
        started = time.monotonic()
        while time.monotonic() < deadline:
            job_cmd = f"<show><jobs><id>{job_id}</id></jobs></show>"
            job_root = self._post_xml(data={"type": "op", "cmd": job_cmd})
            assert job_root is not None
            status = (job_root.findtext(".//job/status") or "").strip().upper()
            if status == "FIN":
                result = (job_root.findtext(".//job/result") or "").strip().upper()
                details = " | ".join(
                    el.text.strip()
                    for el in job_root.findall(".//job/details/line")
                    if el.text
                )
                if result == "OK":
                    self._dirty = False
                    elapsed = time.monotonic() - started
                    return f"Commit job {job_id} concluído (OK) em {elapsed:.1f}s."
                raise DriverError(
                    f"Commit job {job_id} falhou (result={result}): {details or 'sem detalhes'}"
                )
            time.sleep(self.poll_interval)

        raise DriverError(f"Timeout ({self.commit_timeout}s) aguardando commit job {job_id} no PAN-OS.")

    def discard_pending_changes(self) -> None:
        revert_el = ET.Element("revert")
        partial_el = ET.SubElement(ET.SubElement(revert_el, "config"), "partial")
        ET.SubElement(ET.SubElement(partial_el, "admin"), "member").text = self.username
        self._post_xml(data={"type": "op", "cmd": _to_xml(revert_el)})
        self._dirty = False

    def get_tunnel_status(self, spec: TunnelSpec) -> TunnelStatus:
        names = self._obj_names(spec)
        gw_name = names["gateway"]

        ike_root = self._post_xml(data={"type": "op", "cmd": "<show><vpn><ike-sa></ike-sa></vpn></show>"})
        ipsec_root = self._post_xml(data={"type": "op", "cmd": "<show><vpn><ipsec-sa></ipsec-sa></vpn></show>"})

        ike_up = False
        ike_details: list[str] = []
        if ike_root is not None:
            for entry in ike_root.findall(".//result//entry"):
                name = (entry.findtext("name") or "").strip()
                if name == gw_name or gw_name in name:
                    state = (entry.findtext("state") or "").strip().lower()
                    ike_details.append(f"IKE({name}): {state or 'active'}")
                    if state not in {"down", "dead", "deleting", "init"}:
                        ike_up = True

        ipsec_up = False
        ipsec_details: list[str] = []
        if ipsec_root is not None:
            for entry in ipsec_root.findall(".//result//entry"):
                name = (entry.findtext("name") or entry.findtext("tunnel") or "").strip()
                if name == spec.name or name.startswith(f"{spec.name}:"):
                    state = (entry.findtext("state") or "").strip().lower()
                    ipsec_details.append(f"IPsec({name}): {state or 'active'}")
                    if state not in {"down", "expired", "deleting"}:
                        ipsec_up = True

        detail = "; ".join([*ike_details, *ipsec_details]) or "Nenhuma SA ativa encontrada."
        return TunnelStatus(
            vendor=self.vendor_name,
            tunnel_name=spec.name,
            ike_sa_up=ike_up,
            ipsec_sa_up=ipsec_up,
            raw_detail=detail,
        )
