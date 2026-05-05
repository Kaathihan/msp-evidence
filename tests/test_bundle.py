"""Tests for evidence bundle packaging and SHA-256 integrity."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from msp_evidence.bundle import build_evidence_bundle, sha256_file
from msp_evidence.collectors import CollectionResult
from msp_evidence.controls import evaluate_controls
from msp_evidence.models import EvidenceSignal


def test_build_evidence_bundle_hashes_and_zip(tmp_path: Path) -> None:
    collection = CollectionResult(
        signals=[
            EvidenceSignal(
                source="local_collector:disk_encryption",
                category="data_protection",
                key="endpoint.disk_encryption",
                value="enabled",
                passed=True,
                details="FileVault is On.",
            ),
            EvidenceSignal(
                source="local_collector:firewall",
                category="secure_configuration",
                key="endpoint.firewall_enabled",
                value="disabled",
                passed=False,
                details="Firewall is disabled.",
            ),
        ],
        raw_artifacts={
            "local-disk-encryption": {"status": "enabled"},
            "local-firewall-status": {"status": "disabled"},
        },
    )
    evals = evaluate_controls("cis-v8-ig1", collection.signals)
    out_dir = tmp_path / "evidence"
    outputs = build_evidence_bundle(
        client="Acme Corp",
        framework="cis-v8-ig1",
        out_dir=out_dir,
        collection=collection,
        evaluations=evals,
    )

    assert outputs.manifest_path.is_file()
    assert outputs.roadmap_path.is_file()
    assert outputs.bundle_zip_path.is_file()

    manifest_data = json.loads(outputs.manifest_path.read_text(encoding="utf-8"))
    assert manifest_data["client"] == "Acme Corp"
    assert manifest_data["framework"] == "cis-v8-ig1"
    assert len(manifest_data["artifacts"]) == 3

    for art in manifest_data["artifacts"]:
        disk_file = out_dir / art["relative_path"]
        assert disk_file.is_file()
        assert sha256_file(disk_file) == art["sha256"]

    with zipfile.ZipFile(outputs.bundle_zip_path, "r") as zf:
        names = set(zf.namelist())
        assert "evidence-manifest.json" in names
        assert "gap-roadmap.md" in names
        assert "artifacts/local-disk-encryption.json" in names
        assert "artifacts/local-firewall-status.json" in names
        assert "artifacts/normalized-signals.json" in names
