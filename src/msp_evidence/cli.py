"""Command-line interface for msp-evidence."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from msp_evidence import __version__
from msp_evidence.bundle import build_evidence_bundle
from msp_evidence.collectors import collect_all
from msp_evidence.controls import evaluate_controls, list_frameworks


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="msp-evidence",
        description="Cross-Vendor Compliance Evidence Collector & Gap Roadmap Generator for MSPs.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    collect_parser = subparsers.add_parser(
        "collect",
        help="Run read-only local collectors, ingest optional tool JSON, and generate an evidence bundle.",
    )
    collect_parser.add_argument(
        "--client",
        required=True,
        help="Client or tenant display name (e.g., 'Acme Corp').",
    )
    collect_parser.add_argument(
        "--framework",
        default="cis-v8-ig1",
        choices=[fid for fid, _ in list_frameworks()],
        help="Compliance framework to evaluate against (default: cis-v8-ig1).",
    )
    collect_parser.add_argument(
        "--out-dir",
        required=True,
        type=Path,
        help="Output directory for evidence-manifest.json, evidence-bundle.zip, and gap-roadmap.md.",
    )
    collect_parser.add_argument(
        "--from-inputs",
        type=Path,
        default=None,
        help="Optional path to exported JSON signals from msp-snap, dns-flightcheck, iam-blast, or restore-prove.",
    )
    collect_parser.add_argument(
        "--json",
        action="store_true",
        help="Print summary output as JSON to stdout.",
    )

    subparsers.add_parser(
        "frameworks",
        help="List supported compliance frameworks.",
    )

    return parser


def _cmd_collect(args: argparse.Namespace) -> int:
    if args.from_inputs is not None and not args.from_inputs.is_file():
        print(f"Error: --from-inputs file not found: {args.from_inputs}", file=sys.stderr)
        return 2

    try:
        collection = collect_all(inputs_path=args.from_inputs)
        evaluations = evaluate_controls(framework=args.framework, signals=collection.signals)
        outputs = build_evidence_bundle(
            client=args.client,
            framework=args.framework,
            out_dir=args.out_dir,
            collection=collection,
            evaluations=evaluations,
        )
    except json.JSONDecodeError as exc:
        print(f"Error: invalid JSON in --from-inputs file: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    summary = outputs.manifest.summary
    if args.json:
        print(
            json.dumps(
                {
                    "client": outputs.manifest.client,
                    "framework": outputs.manifest.framework,
                    "summary": summary,
                    "manifest": str(outputs.manifest_path),
                    "bundle_zip": str(outputs.bundle_zip_path),
                    "gap_roadmap": str(outputs.roadmap_path),
                },
                indent=2,
            )
        )
    else:
        print(f"MSP Evidence Collection Complete — {outputs.manifest.client} ({outputs.manifest.framework})")
        print(
            f"  Controls: {summary['total_controls']} total | "
            f"{summary['passed']} passed | "
            f"{summary['failed']} failed | "
            f"{summary['manual_review']} manual review"
        )
        print(f"  Manifest: {outputs.manifest_path}")
        print(f"  Bundle:   {outputs.bundle_zip_path}")
        print(f"  Roadmap:  {outputs.roadmap_path}")

    return 0


def _cmd_frameworks() -> int:
    for fid, name in list_frameworks():
        print(f"{fid:16s}  {name}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "collect":
        return _cmd_collect(args)
    if args.command == "frameworks":
        return _cmd_frameworks()
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
