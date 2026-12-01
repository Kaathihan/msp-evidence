# msp-evidence

[![CI](https://github.com/Kaathihan/msp-evidence/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/msp-evidence/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/msp-evidence/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/msp-evidence/actions/workflows/codeql.yml)

**Cross-Vendor Compliance Evidence Collector & Gap Roadmap Generator** for Managed Service Providers (MSPs).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="msp-evidence terminal preview" src="assets/hero-dark.svg" width="880">
</picture>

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

## Field Use Cases

### 1. Quarterly vCIO & Cyber Insurance Readiness Audit
- **Scenario**: A regulated SMB client needs verifiable proof of endpoint encryption, MFA enforcement, DMARC, and immutable backups ahead of a cyber insurance renewal.
- **Command**: `msp-evidence collect --client "Acme Corp" --framework cis-v8-ig1 --from-inputs inputs.json --out-dir ./q4-evidence`
- **Outcome**: Produces a SHA-256-hashed `evidence-bundle.zip` for underwriters and a prioritized `gap-roadmap.md` highlighting remaining patch or backup gaps.

### 2. Healthcare Client HIPAA Security Rule Pre-Assessment
- **Scenario**: Onboarding a multi-clinic healthcare provider where auditors require mapped evidence against 45 CFR Part 164 technical safeguards.
- **Command**: `msp-evidence collect --client "Northside Clinic" --framework hipaa-security --from-inputs clinic-signals.json --out-dir ./hipaa-audit`
- **Outcome**: Maps local host posture and `iam-blast` / `restore-prove` telemetry directly to HIPAA controls with tamper-evident artifact digests in `evidence-manifest.json`.

### 3. Standardized NIST CSF 2.0 Baseline Across MSP Tenants
- **Scenario**: An MSP engineering team wants a repeatable, zero-dependency compliance check across Mac, Linux, and Windows endpoints before QBRs.
- **Command**: `msp-evidence collect --client "Contoso Legal" --framework nist-csf-2 --out-dir ./qbr-evidence`
- **Outcome**: Runs read-only local collectors without installing third-party agents and generates a consistent executive gap roadmap for the QBR deck.

## Runnable Examples

Self-contained demo scripts and sample outputs are available in [`examples/`](examples/):

- [`examples/demo.sh`](examples/demo.sh) — macOS/Linux bash script that runs `msp-evidence collect --client "Acme Corp" --framework cis-v8-ig1` into a temporary directory.
- [`examples/demo.ps1`](examples/demo.ps1) — Windows PowerShell equivalent.
- [`examples/sample-gap-roadmap.md`](examples/sample-gap-roadmap.md) — Sample CIS Controls v8 IG1 gap & remediation roadmap generated by the CLI.

```bash
./examples/demo.sh
```

## Development & Testing

```bash
.venv/bin/pytest
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model, security controls, known limits, and private vulnerability reporting.
