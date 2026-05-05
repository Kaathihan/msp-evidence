"""Tests for the msp-evidence CLI."""

from __future__ import annotations

import json
from pathlib import Path

from msp_evidence.cli import main


def test_cli_frameworks(capsys) -> None:
    rc = main(["frameworks"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "cis-v8-ig1" in out
    assert "hipaa-security" in out
    assert "nist-csf-2" in out


def test_cli_collect_with_inputs_json(tmp_path: Path, capsys) -> None:
    inputs_path = tmp_path / "inputs.json"
    inputs_path.write_text(
        json.dumps(
            {
                "msp-snap": {"asset_inventory_complete": True, "edr_active": True, "patch_compliance_pct": 99.0},
                "dns-flightcheck": {"spf_valid": True, "dmarc_enforced": True, "dkim_configured": True},
                "iam-blast": {"mfa_enforced": True, "admin_mfa_enforced": True, "stale_accounts_count": 0},
                "restore-prove": {"restore_verified": True, "immutable_backups": True, "backup_encrypted": True},
            }
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = main(
        [
            "collect",
            "--client",
            "Acme Corp",
            "--framework",
            "cis-v8-ig1",
            "--out-dir",
            str(out_dir),
            "--from-inputs",
            str(inputs_path),
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["client"] == "Acme Corp"
    assert payload["framework"] == "cis-v8-ig1"
    assert (out_dir / "evidence-manifest.json").is_file()
    assert (out_dir / "evidence-bundle.zip").is_file()
    assert (out_dir / "gap-roadmap.md").is_file()


def test_cli_collect_missing_inputs_file(tmp_path: Path, capsys) -> None:
    rc = main(
        [
            "collect",
            "--client",
            "Acme Corp",
            "--out-dir",
            str(tmp_path / "out"),
            "--from-inputs",
            str(tmp_path / "does-not-exist.json"),
        ]
    )
    assert rc == 2
    assert "not found" in capsys.readouterr().err
