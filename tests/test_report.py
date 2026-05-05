"""Tests for gap-roadmap.md Markdown report generation."""

from __future__ import annotations

from msp_evidence.models import (
    ArtifactRecord,
    ControlEvaluation,
    ControlStatus,
    EvidenceManifest,
    Priority,
)
from msp_evidence.report import render_gap_roadmap


def test_render_gap_roadmap_groups_by_priority() -> None:
    manifest = EvidenceManifest(
        schema_version="1.0.0",
        client="Acme Corp",
        framework="cis-v8-ig1",
        framework_name="CIS Controls v8 (Implementation Group 1)",
        generated_at="2026-12-01T08:00:00+00:00",
        hostname="mac-01",
        os_platform="Darwin 24.0.0 (arm64)",
        summary={
            "total_controls": 3,
            "passed": 1,
            "failed": 1,
            "manual_review": 1,
            "artifacts_count": 1,
        },
        controls=[
            ControlEvaluation(
                control_id="CIS-1.1",
                framework="cis-v8-ig1",
                category="1. Inventory",
                title="Asset Inventory",
                status=ControlStatus.PASS,
                priority=Priority.MEDIUM,
                rationale="[PASS] endpoint.os_inventory",
                remediation="Keep updating",
                evidence_refs=["local_collector:os_posture"],
            ),
            ControlEvaluation(
                control_id="CIS-3.6",
                framework="cis-v8-ig1",
                category="3. Data Protection",
                title="Encrypt Data on End-User Devices",
                status=ControlStatus.FAIL,
                priority=Priority.CRITICAL,
                rationale="[FAIL] endpoint.disk_encryption: FileVault is Off",
                remediation="Enable FileVault via MDM.",
                evidence_refs=["local_collector:disk_encryption"],
            ),
            ControlEvaluation(
                control_id="CIS-11.5",
                framework="cis-v8-ig1",
                category="11. Data Recovery",
                title="Test Data Recovery",
                status=ControlStatus.MANUAL_REVIEW,
                priority=Priority.HIGH,
                rationale="Missing required signal(s): restore_prove.restore_verified",
                remediation="Run restore-prove.",
                evidence_refs=[],
            ),
        ],
        artifacts=[
            ArtifactRecord(
                artifact_id="local-disk-encryption",
                filename="local-disk-encryption.json",
                relative_path="artifacts/local-disk-encryption.json",
                source="local-disk-encryption",
                sha256="abc123",
                size_bytes=42,
            )
        ],
    )

    md = render_gap_roadmap(manifest)
    assert "# Compliance Gap & Remediation Roadmap — Acme Corp" in md
    assert "### Critical Priority (1)" in md
    assert "### High Priority (1)" in md
    assert "[FAIL] CIS-3.6" in md
    assert "[MANUAL REVIEW] CIS-11.5" in md
    assert "## Verified Passing Controls (1)" in md
    assert "abc123" in md
    assert md.index("### Critical Priority") < md.index("### High Priority")
