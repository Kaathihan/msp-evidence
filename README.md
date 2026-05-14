# msp-evidence

**Cross-Vendor Compliance Evidence Collector & Gap Roadmap Generator** for Managed Service Providers (MSPs).

`msp-evidence` runs read-only local endpoint collectors, ingests exported JSON telemetry from companion MSP security tools (`msp-snap`, `dns-flightcheck`, `iam-blast`, `restore-prove`), maps signals to compliance controls (**CIS Controls v8 IG1**, **HIPAA Security Rule**, **NIST CSF 2.0**), and generates an auditor-ready SHA-256-hashed evidence bundle alongside a client-facing remediation roadmap.

Built with **zero runtime dependencies** (Python >= 3.11 standard library only).

## Architecture

```mermaid
flowchart LR
    subgraph Local["Read-Only Local Collectors"]
        A1["Disk Encryption<br/>(FileVault / BitLocker / LUKS)"]
        A2["Host Firewall<br/>(socketfilterfw / ufw / netsh)"]
        A3["OS & Patch Posture<br/>(sw_vers / os-release / platform)"]
    end

    subgraph External["Optional Vendor JSON Inputs (--from-inputs)"]
        B1["msp-snap<br/>(Inventory, EDR, Patch %)"]
        B2["dns-flightcheck<br/>(SPF, DKIM, DMARC)"]
        B3["iam-blast<br/>(MFA, Dormant Accounts, Least Priv)"]
        B4["restore-prove<br/>(Restore Tests, Immutability, Encryption)"]
    end

    C["Control Evaluation Engine<br/>(CIS v8 IG1 / HIPAA / NIST CSF 2.0)"]
    D["SHA-256 Hasher & Bundler"]

    subgraph Outputs["Auditor & Client Outputs"]
        O1["evidence-manifest.json"]
        O2["evidence-bundle.zip"]
        O3["gap-roadmap.md"]
    end

    A1 & A2 & A3 --> C
    B1 & B2 & B3 & B4 --> C
    C --> D
    D --> O1 & O2 & O3
```

## Installation

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

## Quick Start

Run local read-only collection for a client:

```bash
.venv/bin/msp-evidence collect \
  --client "Acme Corp" \
  --framework cis-v8-ig1 \
  --out-dir ./evidence
```

Include exported JSON signals from `msp-snap`, `dns-flightcheck`, `iam-blast`, and `restore-prove`:

```bash
.venv/bin/msp-evidence collect \
  --client "Acme Corp" \
  --framework cis-v8-ig1 \
  --out-dir ./evidence \
  --from-inputs inputs.json
```

List supported frameworks:

```bash
.venv/bin/msp-evidence frameworks
```

## Supported Frameworks

| Framework ID | Description |
| --- | --- |
| `cis-v8-ig1` | CIS Controls v8 (Implementation Group 1) |
| `hipaa-security` | HIPAA Security Rule (45 CFR Part 164) |
| `nist-csf-2` | NIST Cybersecurity Framework 2.0 |

## Example `--from-inputs` JSON

```json
{
  "msp-snap": {
    "asset_inventory_complete": true,
    "edr_active": true,
    "patch_compliance_pct": 97.5
  },
  "dns-flightcheck": {
    "domain": "acme.com",
    "spf_valid": true,
    "dmarc_enforced": true,
    "dkim_configured": true
  },
  "iam-blast": {
    "mfa_enforced": true,
    "admin_mfa_enforced": true,
    "stale_accounts_count": 0,
    "excessive_privileges_count": 0
  },
  "restore-prove": {
    "restore_verified": true,
    "immutable_backups": true,
    "backup_encrypted": true,
    "last_restore_tested": "2026-11-28"
  }
}
```

## Generated Outputs

- `evidence-manifest.json` — Complete machine-readable manifest with control evaluations, summary counts, and SHA-256 digests + byte sizes of every collected artifact.
- `evidence-bundle.zip` — Auditor-ready ZIP archive containing `evidence-manifest.json`, `gap-roadmap.md`, and `artifacts/*.json`.
- `gap-roadmap.md` — Client-facing Markdown remediation roadmap grouped by priority (`Critical`, `High`, `Medium`, `Low`).

## Development & Testing

```bash
.venv/bin/pytest
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, security controls, known limits, and private vulnerability reporting.
