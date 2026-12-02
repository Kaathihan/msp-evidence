# msp-evidence

[![CI](https://github.com/Kaathihan/msp-evidence/actions/workflows/ci.yml/badge.svg)](https://github.com/Kaathihan/msp-evidence/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Kaathihan/msp-evidence/actions/workflows/codeql.yml/badge.svg)](https://github.com/Kaathihan/msp-evidence/actions/workflows/codeql.yml)

Compliance evidence collector and gap roadmap generator for MSPs. Python 3.11+, zero runtime dependencies.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="msp-evidence terminal preview" src="assets/hero-dark.svg" width="880">
</picture>

`msp-evidence` runs read-only local checks (disk encryption, host firewall, OS and patch posture) and optionally ingests JSON exports from `msp-snap`, `dns-flightcheck`, `iam-blast`, and `restore-prove`. It maps those signals to `cis-v8-ig1`, `hipaa-security`, or `nist-csf-2`, then writes `evidence-manifest.json` (with SHA-256 digests and byte sizes), `gap-roadmap.md`, and `evidence-bundle.zip`.

## How it works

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

## Install

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

## Usage

Collect local evidence for a client:

```bash
.venv/bin/msp-evidence collect \
  --client "Acme Corp" \
  --framework cis-v8-ig1 \
  --out-dir ./evidence
```

Pass `--from-inputs inputs.json` to merge exported JSON from `msp-snap`, `dns-flightcheck`, `iam-blast`, and `restore-prove`. List supported frameworks (`cis-v8-ig1`, `hipaa-security`, `nist-csf-2`) with:

```bash
.venv/bin/msp-evidence frameworks
```

## Examples

Run [`examples/demo.sh`](examples/demo.sh) (or [`examples/demo.ps1`](examples/demo.ps1) on Windows) to generate a sample bundle in a temporary directory. See [`examples/sample-gap-roadmap.md`](examples/sample-gap-roadmap.md) for sample output.

## Tests

```bash
.venv/bin/pytest -q
```

15 tests covering local collectors, framework mapping, SHA-256 manifest generation, and CLI output.

## Security

See [SECURITY.md](SECURITY.md) for the threat model, controls, known limits, and vulnerability reporting.
