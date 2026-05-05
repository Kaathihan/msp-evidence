"""Tests for compliance control evaluation engine."""

from __future__ import annotations

import pytest

from msp_evidence.controls import evaluate_controls, list_frameworks
from msp_evidence.models import ControlStatus, EvidenceSignal


def _sig(key: str, passed: bool | None, source: str = "test") -> EvidenceSignal:
    return EvidenceSignal(
        source=source,
        category="test",
        key=key,
        value=passed,
        passed=passed,
        details=f"{key}={passed}",
    )


def test_list_frameworks() -> None:
    fids = [fid for fid, _ in list_frameworks()]
    assert "cis-v8-ig1" in fids
    assert "hipaa-security" in fids
    assert "nist-csf-2" in fids


def test_unsupported_framework_raises() -> None:
    with pytest.raises(ValueError, match="Unsupported framework"):
        evaluate_controls("soc2-invalid", [])


def test_cis_v8_ig1_mixed_evaluation() -> None:
    signals = [
        _sig("endpoint.os_inventory", True, "local_collector:os_posture"),
        _sig("endpoint.disk_encryption", True, "local_collector:disk_encryption"),
        _sig("endpoint.firewall_enabled", False, "local_collector:firewall"),
        _sig("iam_blast.mfa_enforced", True, "external:iam-blast"),
        _sig("iam_blast.stale_accounts", False, "external:iam-blast"),
    ]
    evals = {e.control_id: e for e in evaluate_controls("cis-v8-ig1", signals)}
    assert evals["CIS-1.1"].status == ControlStatus.PASS
    assert evals["CIS-3.6"].status == ControlStatus.PASS
    assert evals["CIS-4.4"].status == ControlStatus.FAIL
    assert evals["CIS-5.2"].status == ControlStatus.PASS
    assert evals["CIS-5.3"].status == ControlStatus.FAIL
    # Missing restore-prove signals -> manual review
    assert evals["CIS-11.5"].status == ControlStatus.MANUAL_REVIEW


def test_hipaa_and_nist_evaluation() -> None:
    signals = [
        _sig("endpoint.disk_encryption", True),
        _sig("restore_prove.backup_encrypted", True),
        _sig("restore_prove.restore_verified", True),
        _sig("restore_prove.immutable_backups", True),
        _sig("iam_blast.mfa_enforced", True),
        _sig("iam_blast.admin_mfa_enforced", True),
        _sig("iam_blast.stale_accounts", True),
        _sig("endpoint.firewall_enabled", True),
        _sig("dns_flightcheck.dmarc_enforced", True),
        _sig("msp_snap.edr_active", True),
        _sig("msp_snap.asset_inventory", True),
        _sig("msp_snap.patch_compliance", True),
    ]
    hipaa = evaluate_controls("hipaa-security", signals)
    assert all(e.status == ControlStatus.PASS for e in hipaa)

    nist = evaluate_controls("nist-csf-2", signals)
    assert all(e.status == ControlStatus.PASS for e in nist)
