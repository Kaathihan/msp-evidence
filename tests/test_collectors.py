"""Tests for local system collectors and external JSON input ingestion."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from msp_evidence.collectors import (
    collect_disk_encryption,
    collect_firewall_status,
    collect_os_posture,
    ingest_external_inputs,
)


def _make_runner(responses: dict[str, tuple[int, str, str]]):
    def runner(cmd: list[str], timeout: int = 5) -> subprocess.CompletedProcess[str]:
        joined = " ".join(cmd)
        for prefix, (rc, out, err) in responses.items():
            if joined.startswith(prefix):
                return subprocess.CompletedProcess(cmd, rc, stdout=out, stderr=err)
        raise FileNotFoundError(cmd[0])

    return runner


def test_disk_encryption_darwin_on_and_off() -> None:
    sig_on, _ = collect_disk_encryption(
        runner=_make_runner({"fdesetup status": (0, "FileVault is On.", "")}),
        system_name="Darwin",
    )
    assert sig_on.passed is True
    assert sig_on.value == "enabled"

    sig_off, _ = collect_disk_encryption(
        runner=_make_runner({"fdesetup status": (0, "FileVault is Off.", "")}),
        system_name="Darwin",
    )
    assert sig_off.passed is False
    assert sig_off.value == "disabled"


def test_disk_encryption_linux_lsblk() -> None:
    lsblk_json = json.dumps({"blockdevices": [{"name": "nvme0n1p2", "type": "crypt", "fstype": "crypto_LUKS"}]})
    sig, _ = collect_disk_encryption(
        runner=_make_runner({"lsblk": (0, lsblk_json, "")}),
        system_name="Linux",
    )
    assert sig.passed is True
    assert sig.value == "enabled"


def test_disk_encryption_windows_bitlocker() -> None:
    sig, _ = collect_disk_encryption(
        runner=_make_runner({"manage-bde": (0, "Conversion Status: Used Space Only Encrypted\nProtection Status: Protection On", "")}),
        system_name="Windows",
    )
    assert sig.passed is True


def test_firewall_darwin_and_linux_and_windows() -> None:
    sig_mac, _ = collect_firewall_status(
        runner=_make_runner({"/usr/libexec/ApplicationFirewall/socketfilterfw": (0, "Firewall is enabled. (State = 1)", "")}),
        system_name="Darwin",
    )
    assert sig_mac.passed is True

    sig_linux, _ = collect_firewall_status(
        runner=_make_runner({"ufw status": (0, "Status: inactive", "")}),
        system_name="Linux",
    )
    assert sig_linux.passed is False

    sig_win, _ = collect_firewall_status(
        runner=_make_runner({"netsh": (0, "Domain Profile Settings:\nState ON\n", "")}),
        system_name="Windows",
    )
    assert sig_win.passed is True


def test_os_posture_darwin() -> None:
    runner = _make_runner(
        {
            "sw_vers": (0, "ProductName:\tmacOS\nProductVersion:\t15.2\nBuildVersion:\t24C101", ""),
            "defaults read": (0, "0", ""),
        }
    )
    sigs, raw = collect_os_posture(runner=runner, system_name="Darwin")
    assert len(sigs) == 2
    assert sigs[0].key == "endpoint.os_inventory"
    assert sigs[0].passed is True
    assert "macOS 15.2" in str(sigs[0].value)
    assert sigs[1].key == "endpoint.os_patch_posture"
    assert sigs[1].passed is True
    assert "sw_vers_parsed" in raw


def test_ingest_external_inputs(tmp_path: Path) -> None:
    inputs_file = tmp_path / "inputs.json"
    inputs_file.write_text(
        json.dumps(
            {
                "msp-snap": {
                    "asset_inventory_complete": True,
                    "edr_active": True,
                    "patch_compliance_pct": 98.5,
                },
                "dns-flightcheck": {
                    "domain": "acme.com",
                    "spf_valid": True,
                    "dmarc_enforced": False,
                    "dkim_configured": True,
                },
                "iam-blast": {
                    "mfa_enforced": True,
                    "admin_mfa_enforced": True,
                    "stale_accounts_count": 2,
                    "excessive_privileges_count": 0,
                },
                "restore-prove": {
                    "restore_verified": True,
                    "immutable_backups": True,
                    "backup_encrypted": True,
                    "last_restore_tested": "2026-11-15",
                },
            }
        ),
        encoding="utf-8",
    )
    result = ingest_external_inputs(inputs_file)
    by_key = {s.key: s for s in result.signals}
    assert by_key["msp_snap.patch_compliance"].passed is True
    assert by_key["dns_flightcheck.dmarc_enforced"].passed is False
    assert by_key["iam_blast.stale_accounts"].passed is False
    assert by_key["restore_prove.restore_verified"].passed is True
    assert set(result.raw_artifacts.keys()) == {
        "input-msp-snap",
        "input-dns-flightcheck",
        "input-iam-blast",
        "input-restore-prove",
    }
