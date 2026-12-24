"""Testes unitários do orquestrador VPN (sem dependência das VMs reais)."""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import MagicMock

from app.drivers.vpn_base import (
    DriftItem,
    DriverError,
    TunnelSpec,
    TunnelStatus,
    VpnCryptoProfile,
)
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


class TestValidateSpec(unittest.TestCase):
    def test_valid_baseline_returns_no_warnings(self) -> None:
        self.assertEqual(validate_spec(_build_spec()), [])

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
