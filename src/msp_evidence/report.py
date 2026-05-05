"""Client-facing Markdown gap & remediation roadmap generator."""

from __future__ import annotations

from msp_evidence.models import (
    PRIORITY_ORDER,
    ControlEvaluation,
    ControlStatus,
    EvidenceManifest,
    Priority,
)


def render_gap_roadmap(manifest: EvidenceManifest) -> str:
    """Render a client-facing gap-roadmap.md from an EvidenceManifest."""
    total = manifest.summary.get("total_controls", 0)
    passed = manifest.summary.get("passed", 0)
    failed = manifest.summary.get("failed", 0)
    manual = manifest.summary.get("manual_review", 0)
    readiness_pct = (passed / total * 100.0) if total > 0 else 0.0

    lines: list[str] = [
        f"# Compliance Gap & Remediation Roadmap — {manifest.client}",
        "",
        f"- **Framework:** {manifest.framework_name} (`{manifest.framework}`)",
        f"- **Generated At:** `{manifest.generated_at}`",
        f"- **Collector Host:** `{manifest.hostname}` ({manifest.os_platform})",
        "",
        "## Executive Summary",
        "",
        "| Metric | Count |",
        "| --- | ---: |",
        f"| Total Controls Evaluated | {total} |",
        f"| Passed | {passed} |",
        f"| Failed (Action Required) | {failed} |",
        f"| Manual Review (Missing / Inconclusive Evidence) | {manual} |",
        f"| **Automated Readiness Score** | **{readiness_pct:.1f}%** |",
        "",
        "## Remediation Roadmap by Priority",
        "",
    ]

    actionable = [
        c
        for c in manifest.controls
        if c.status in (ControlStatus.FAIL, ControlStatus.MANUAL_REVIEW)
    ]

    if not actionable:
        lines.append("All evaluated controls passed. No remediation gaps detected.")
        lines.append("")
    else:
        grouped: dict[Priority, list[ControlEvaluation]] = {p: [] for p in Priority}
        for ctrl in actionable:
            grouped[ctrl.priority].append(ctrl)

        for priority in sorted(Priority, key=lambda p: PRIORITY_ORDER[p]):
            items = grouped[priority]
            if not items:
                continue
            lines.append(f"### {priority.value.capitalize()} Priority ({len(items)})")
            lines.append("")
            for ctrl in items:
                badge = "FAIL" if ctrl.status == ControlStatus.FAIL else "MANUAL REVIEW"
                refs = ", ".join(f"`{r}`" for r in ctrl.evidence_refs) if ctrl.evidence_refs else "`none`"
                lines.extend(
                    [
                        f"#### [{badge}] {ctrl.control_id}: {ctrl.title}",
                        "",
                        f"- **Category:** {ctrl.category}",
                        f"- **Finding:** {ctrl.rationale}",
                        f"- **Evidence Sources:** {refs}",
                        f"- **Recommended Remediation:** {ctrl.remediation}",
                        "",
                    ]
                )

    passed_controls = [c for c in manifest.controls if c.status == ControlStatus.PASS]
    lines.append(f"## Verified Passing Controls ({len(passed_controls)})")
    lines.append("")
    if not passed_controls:
        lines.append("No controls have been verified as passing yet.")
        lines.append("")
    else:
        lines.append("| Control ID | Title | Evidence Sources |")
        lines.append("| --- | --- | --- |")
        for ctrl in passed_controls:
            refs = ", ".join(ctrl.evidence_refs) if ctrl.evidence_refs else "local"
            lines.append(f"| `{ctrl.control_id}` | {ctrl.title} | `{refs}` |")
        lines.append("")

    lines.append("## Evidence Artifact Integrity (SHA-256)")
    lines.append("")
    lines.append("| Artifact ID | Path | Size (bytes) | SHA-256 |")
    lines.append("| --- | --- | ---: | --- |")
    for art in manifest.artifacts:
        lines.append(
            f"| `{art.artifact_id}` | `{art.relative_path}` | {art.size_bytes} | `{art.sha256}` |"
        )
    lines.append("")

    return "\n".join(lines)
