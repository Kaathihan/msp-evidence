"""Evidence artifact hashing, manifest generation, and ZIP bundle packaging."""

from __future__ import annotations

import hashlib
import json
import platform
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from msp_evidence.collectors import CollectionResult
from msp_evidence.controls import FRAMEWORK_NAMES
from msp_evidence.models import (
    ArtifactRecord,
    ControlEvaluation,
    ControlStatus,
    EvidenceManifest,
    utc_now_iso,
)
from msp_evidence.report import render_gap_roadmap

SCHEMA_VERSION = "1.0.0"


@dataclass(slots=True)
class BundleOutputs:
    """Paths to all generated output files."""

    out_dir: Path
    manifest_path: Path
    bundle_zip_path: Path
    roadmap_path: Path
    manifest: EvidenceManifest


def sha256_file(path: Path) -> str:
    """Compute the hex SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def build_evidence_bundle(
    client: str,
    framework: str,
    out_dir: Path,
    collection: CollectionResult,
    evaluations: list[ControlEvaluation],
) -> BundleOutputs:
    """Write artifacts, compute SHA-256 hashes, and generate manifest, roadmap, and ZIP bundle."""
    out_dir = out_dir.resolve()
    artifacts_dir = out_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    generated_at = utc_now_iso()
    artifact_records: list[ArtifactRecord] = []

    # Persist each raw artifact payload
    for artifact_id in sorted(collection.raw_artifacts):
        payload = collection.raw_artifacts[artifact_id]
        filename = f"{artifact_id}.json"
        rel_path = f"artifacts/{filename}"
        file_path = artifacts_dir / filename
        _write_json(file_path, payload)
        artifact_records.append(
            ArtifactRecord(
                artifact_id=artifact_id,
                filename=filename,
                relative_path=rel_path,
                source=artifact_id,
                sha256=sha256_file(file_path),
                size_bytes=file_path.stat().st_size,
                collected_at=generated_at,
            )
        )

    # Persist normalized signals snapshot as an artifact
    norm_filename = "normalized-signals.json"
    norm_path = artifacts_dir / norm_filename
    _write_json(norm_path, [s.to_dict() for s in collection.signals])
    artifact_records.append(
        ArtifactRecord(
            artifact_id="normalized-signals",
            filename=norm_filename,
            relative_path=f"artifacts/{norm_filename}",
            source="msp-evidence:normalizer",
            sha256=sha256_file(norm_path),
            size_bytes=norm_path.stat().st_size,
            collected_at=generated_at,
        )
    )

    passed_count = sum(1 for c in evaluations if c.status == ControlStatus.PASS)
    failed_count = sum(1 for c in evaluations if c.status == ControlStatus.FAIL)
    manual_count = sum(1 for c in evaluations if c.status == ControlStatus.MANUAL_REVIEW)

    manifest = EvidenceManifest(
        schema_version=SCHEMA_VERSION,
        client=client,
        framework=framework,
        framework_name=FRAMEWORK_NAMES.get(framework, framework),
        generated_at=generated_at,
        hostname=platform.node() or "unknown-host",
        os_platform=f"{platform.system()} {platform.release()} ({platform.machine()})",
        summary={
            "total_controls": len(evaluations),
            "passed": passed_count,
            "failed": failed_count,
            "manual_review": manual_count,
            "artifacts_count": len(artifact_records),
        },
        controls=evaluations,
        artifacts=artifact_records,
    )

    manifest_path = out_dir / "evidence-manifest.json"
    _write_json(manifest_path, manifest.to_dict())

    roadmap_path = out_dir / "gap-roadmap.md"
    roadmap_path.write_text(render_gap_roadmap(manifest), encoding="utf-8")

    bundle_zip_path = out_dir / "evidence-bundle.zip"
    with zipfile.ZipFile(bundle_zip_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(manifest_path, arcname="evidence-manifest.json")
        zf.write(roadmap_path, arcname="gap-roadmap.md")
        for record in artifact_records:
            zf.write(out_dir / record.relative_path, arcname=record.relative_path)

    return BundleOutputs(
        out_dir=out_dir,
        manifest_path=manifest_path,
        bundle_zip_path=bundle_zip_path,
        roadmap_path=roadmap_path,
        manifest=manifest,
    )
