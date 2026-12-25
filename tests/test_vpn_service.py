"""Testes unitários do orquestrador VPN e carregamento de configuração."""

from __future__ import annotations

import os
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from app.drivers.vpn_base import (
    DriftItem,
    DriverError,
    TunnelSpec,
    TunnelStatus,
    VpnCryptoProfile,
)
from app.vpn_config import load_vpn_settings
from app.vpn_service import VpnOrchestrator, validate_spec


def _build_spec(**overrides: object) -> TunnelSpec:
    defaults: dict[str, object] = {
        "name": "VPN_FGT_PA_LAB",
        "psk": "ChaveSuperForteDeLab2026!@#",
        "fgt_wan_ip": "198.51.100.1",
        "pa_wan_ip": "198.51.100.2",
        "fgt_local_id": "fgt-ipsec.lab",
        "pa_local_id": "pa-ipsec.lab",
        "fgt_protected_subnet": "10.200.1.0/24",
        "pa_protected_subnet": "10.200.2.0/24",
        "crypto": VpnCryptoProfile(),
    }
    defaults.update(overrides)
    return TunnelSpec(**defaults)  # type: ignore[arg-type]


def _make_driver(vendor_name: str) -> MagicMock:
    driver = MagicMock()
    driver.vendor_name = vendor_name
    driver.inspect_vpn_drift.return_value = []
    driver.export_backup.return_value = Path(f"backups/{vendor_name}.bak")
    driver.apply_vpn_config.return_value = [f"{vendor_name}: aplicado"]
    driver.commit_if_needed.return_value = "FIN/OK"
    driver.get_tunnel_status.return_value = TunnelStatus(
        vendor=vendor_name,
        tunnel_name="VPN_FGT_PA_LAB",
        ike_sa_up=True,
        ipsec_sa_up=True,
    )
    return driver


class TestLoadVpnSettings(unittest.TestCase):
    def test_loads_tunnel_ips_into_tunnel_spec(self) -> None:
        env = {
            "FGT_HOST": "172.17.1.3",
            "FGT_API_TOKEN": "fake-token",
            "PA_HOST": "172.17.1.8",
            "PA_USER": "admin",
            "PA_PASS": "fake-pass",
            "VPN_TUNNEL_NAME": "VPN_FGT_PA_LAB",
            "VPN_PSK": "ChaveSuperForteDeLab2026!@#",
            "VPN_FGT_WAN_IP": "172.17.1.3",
            "VPN_PA_WAN_IP": "172.17.1.99",
            "VPN_FGT_LOCAL_ID": "fgt-ipsec.lab",
            "VPN_PA_LOCAL_ID": "pa-ipsec.lab",
            "VPN_FGT_PROTECTED_SUBNET": "198.18.1.1/32",
            "VPN_PA_PROTECTED_SUBNET": "198.18.2.1/32",
            "FGT_TUNNEL_IP": "169.255.1.1/30",
            "PA_TUNNEL_IP": "169.255.1.2/30",
        }
        with patch.dict(os.environ, env, clear=True), patch(
            "app.vpn_config.load_dotenv"
        ):
            loaded = load_vpn_settings()

        self.assertEqual(loaded.tunnel.fgt_tunnel_ip, "169.255.1.1/30")
        self.assertEqual(loaded.tunnel.pa_tunnel_ip, "169.255.1.2/30")

    def test_defaults_tunnel_ips_to_empty_when_omitted(self) -> None:
        env = {
            "FGT_HOST": "172.17.1.3",
            "FGT_API_TOKEN": "fake-token",
            "PA_HOST": "172.17.1.8",
            "PA_USER": "admin",
            "PA_PASS": "fake-pass",
            "VPN_TUNNEL_NAME": "VPN_FGT_PA_LAB",
            "VPN_PSK": "ChaveSuperForteDeLab2026!@#",
            "VPN_FGT_WAN_IP": "172.17.1.3",
            "VPN_PA_WAN_IP": "172.17.1.99",
            "VPN_FGT_LOCAL_ID": "fgt-ipsec.lab",
            "VPN_PA_LOCAL_ID": "pa-ipsec.lab",
            "VPN_FGT_PROTECTED_SUBNET": "198.18.1.1/32",
            "VPN_PA_PROTECTED_SUBNET": "198.18.2.1/32",
        }
        with patch.dict(os.environ, env, clear=True), patch(
            "app.vpn_config.load_dotenv"
        ):
            loaded = load_vpn_settings()

        self.assertEqual(loaded.tunnel.fgt_tunnel_ip, "")
        self.assertEqual(loaded.tunnel.pa_tunnel_ip, "")


class TestValidateSpec(unittest.TestCase):
    def test_valid_baseline_returns_no_warnings(self) -> None:
        self.assertEqual(validate_spec(_build_spec()), [])

    def test_valid_rfc1918_and_rfc3927_tunnel_ips_return_no_warnings(self) -> None:
        for fgt_ip, pa_ip in (
            ("10.255.1.1/30", "10.255.1.2/30"),
            ("169.254.1.1/30", "169.254.1.2/30"),
        ):
            self.assertEqual(
                validate_spec(_build_spec(fgt_tunnel_ip=fgt_ip, pa_tunnel_ip=pa_ip)),
                [],
            )

    def test_warns_on_non_rfc1918_rfc3927_tunnel_subnet(self) -> None:
        warnings = validate_spec(
            _build_spec(fgt_tunnel_ip="169.255.1.1/30", pa_tunnel_ip="169.255.1.2/30")
        )
        self.assertEqual(len(warnings), 1)
        self.assertIn("169.255.1.0/30", warnings[0])

    def test_rejects_partial_tunnel_ip_configuration(self) -> None:
        with self.assertRaises(ValueError):
            validate_spec(_build_spec(fgt_tunnel_ip="169.255.1.1/30"))
        with self.assertRaises(ValueError):
            validate_spec(_build_spec(pa_tunnel_ip="169.255.1.2/30"))

    def test_rejects_tunnel_ip_without_cidr(self) -> None:
        with self.assertRaises(ValueError):
            validate_spec(
                _build_spec(fgt_tunnel_ip="169.255.1.1", pa_tunnel_ip="169.255.1.2")
            )

    def test_rejects_equal_tunnel_ips(self) -> None:
        with self.assertRaises(ValueError):
            validate_spec(
                _build_spec(
                    fgt_tunnel_ip="169.255.1.1/30", pa_tunnel_ip="169.255.1.1/30"
                )
            )

    def test_rejects_tunnel_ips_in_different_subnets(self) -> None:
        with self.assertRaises(ValueError):
            validate_spec(
                _build_spec(
                    fgt_tunnel_ip="169.255.1.1/30", pa_tunnel_ip="169.255.2.2/30"
                )
            )

    def test_rejects_network_or_broadcast_tunnel_ip(self) -> None:
        with self.assertRaises(ValueError):
            validate_spec(
                _build_spec(
                    fgt_tunnel_ip="169.255.1.0/30", pa_tunnel_ip="169.255.1.2/30"
                )
            )
        with self.assertRaises(ValueError):
            validate_spec(
                _build_spec(
                    fgt_tunnel_ip="169.255.1.1/30", pa_tunnel_ip="169.255.1.3/30"
                )
            )

    def test_rejects_tunnel_subnet_overlapping_protected_subnet(self) -> None:
        with self.assertRaises(ValueError):
            validate_spec(
                _build_spec(
                    fgt_tunnel_ip="10.200.1.1/30", pa_tunnel_ip="10.200.1.2/30"
                )
            )

    def test_rejects_tunnel_subnet_containing_wan_ip(self) -> None:
        with self.assertRaises(ValueError):
            validate_spec(
                _build_spec(
                    fgt_tunnel_ip="198.51.100.2/30", pa_tunnel_ip="198.51.100.1/30"
                )
            )

    def test_rejects_wan_ip_with_prefix_mask(self) -> None:
        with self.assertRaises(ValueError):
            validate_spec(_build_spec(fgt_wan_ip="198.51.100.1/24"))

    def test_rejects_overlapping_subnets(self) -> None:
        spec = _build_spec(
            fgt_protected_subnet="10.200.0.0/16",
            pa_protected_subnet="10.200.2.0/24",
        )
        with self.assertRaises(ValueError):
            validate_spec(spec)

    def test_rejects_host_bits_in_cidr(self) -> None:
        with self.assertRaises(ValueError):
            validate_spec(_build_spec(fgt_protected_subnet="10.200.1.1/24"))

    def test_rejects_short_psk(self) -> None:
        with self.assertRaises(ValueError):
            validate_spec(_build_spec(psk="curta"))

    def test_rejects_equal_wan_ips(self) -> None:
        with self.assertRaises(ValueError):
            validate_spec(_build_spec(pa_wan_ip="198.51.100.1"))

    def test_warns_on_legacy_lab_crypto(self) -> None:
        legacy = VpnCryptoProfile(encryption="des", dh_group=2)
        warnings = validate_spec(_build_spec(crypto=legacy))
        self.assertEqual(len(warnings), 2)


class TestVpnOrchestrator(unittest.TestCase):
    def test_dry_run_does_not_backup_apply_or_commit(self) -> None:
        fgt = _make_driver("fortios")
        pa = _make_driver("paloalto")
        pa.inspect_vpn_drift.return_value = [
            DriftItem("paloalto", "ike_gateway", "198.51.100.1", "ausente")
        ]

        report = VpnOrchestrator(fgt, pa).run(_build_spec(), dry_run=True)

        self.assertTrue(report.dry_run)
        self.assertEqual(len(report.drift_before), 1)
        pa.export_backup.assert_not_called()
        pa.apply_vpn_config.assert_not_called()
        fgt.apply_vpn_config.assert_not_called()
        pa.commit_if_needed.assert_not_called()

    def test_idempotent_when_no_drift_exists(self) -> None:
        fgt = _make_driver("fortios")
        pa = _make_driver("paloalto")

        report = VpnOrchestrator(fgt, pa).run(_build_spec())

        self.assertIsNone(report.error)
        self.assertEqual(report.drift_before, [])
        pa.export_backup.assert_not_called()
        fgt.export_backup.assert_not_called()
        pa.apply_vpn_config.assert_not_called()
        fgt.apply_vpn_config.assert_not_called()
        pa.commit_if_needed.assert_not_called()
        self.assertTrue(report.statuses["paloalto"].ipsec_sa_up)
        self.assertTrue(report.statuses["fortios"].ipsec_sa_up)

    def test_happy_path_orders_pa_apply_then_fgt_then_pa_commit(self) -> None:
        manager = MagicMock()
        fgt = _make_driver("fortios")
        pa = _make_driver("paloalto")
        manager.attach_mock(pa, "pa")
        manager.attach_mock(fgt, "fgt")

        pa.inspect_vpn_drift.return_value = [
            DriftItem("paloalto", "ipsec_tunnel", "VPN_FGT_PA_LAB", "ausente")
        ]
        fgt.inspect_vpn_drift.return_value = [
            DriftItem("fortios", "phase1", "VPN_FGT_PA_LAB", "ausente")
        ]

        report = VpnOrchestrator(fgt, pa).run(_build_spec())

        self.assertIsNone(report.error)
        self.assertFalse(report.partial_failure)
        self.assertEqual(report.commit_result, "FIN/OK")

        write_calls = [
            c[0]
            for c in manager.mock_calls
            if c[0] in {"pa.apply_vpn_config", "fgt.apply_vpn_config", "pa.commit_if_needed"}
        ]
        self.assertEqual(
            write_calls,
            ["pa.apply_vpn_config", "fgt.apply_vpn_config", "pa.commit_if_needed"],
        )

    def test_pa_apply_failure_discards_candidate_without_touching_fgt(self) -> None:
        fgt = _make_driver("fortios")
        pa = _make_driver("paloalto")
        pa.inspect_vpn_drift.return_value = [
            DriftItem("paloalto", "ike_crypto", "aes256", "ausente")
        ]
        fgt.inspect_vpn_drift.return_value = [
            DriftItem("fortios", "phase1", "VPN_FGT_PA_LAB", "ausente")
        ]
        pa.apply_vpn_config.side_effect = DriverError("XPath inválido", status_code=400)

        report = VpnOrchestrator(fgt, pa).run(_build_spec())

        self.assertIn("XPath inválido", report.error or "")
        self.assertFalse(report.partial_failure)
        pa.discard_pending_changes.assert_called_once()
        fgt.apply_vpn_config.assert_not_called()

    def test_pa_commit_failure_after_fgt_apply_flags_partial_failure(self) -> None:
        fgt = _make_driver("fortios")
        pa = _make_driver("paloalto")
        pa.inspect_vpn_drift.return_value = [
            DriftItem("paloalto", "ipsec_tunnel", "VPN_FGT_PA_LAB", "ausente")
        ]
        fgt.inspect_vpn_drift.return_value = [
            DriftItem("fortios", "phase1", "VPN_FGT_PA_LAB", "ausente")
        ]
        pa.commit_if_needed.side_effect = DriverError("Commit rejeitado")

        report = VpnOrchestrator(fgt, pa).run(_build_spec())

        self.assertEqual(report.error, "Commit rejeitado")
        self.assertTrue(report.partial_failure)
        pa.discard_pending_changes.assert_called_once()
        fgt.apply_vpn_config.assert_called_once()


if __name__ == "__main__":
    unittest.main()
