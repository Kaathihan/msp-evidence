# Security Policy — msp-evidence

## What needs protecting

`msp-evidence` collects read-only local endpoint telemetry, ingests JSON exports from companion MSP tools, maps signals to CIS/HIPAA/NIST CSF controls, and packages a SHA-256-hashed `evidence-bundle.zip`.

- **Assets at risk:** Compliance evidence bundles, client posture gaps, and integrity of `evidence-manifest.json`.
- **Threat actors & vectors:** Tampering with collected evidence artifacts between collection and audit; path traversal when reading companion JSON inputs or writing ZIP archives; accidental inclusion of unredacted host secrets in evidence artifacts.

## Security controls

| Control | How it works | Framework mapping |
|---|---|---|
| SHA-256 evidence manifest (`bundle.py`) | Hashes every artifact included in `evidence-bundle.zip` inside `evidence-manifest.json` for tamper detection. | OWASP A08 (Software & Data Integrity) |
| Read-only local collectors (`collectors.py`) | Collects posture signals without modifying system configuration. | CIS Least Privilege |
| Zero external runtime dependencies | Python 3.11+ standard library only, minimizing supply-chain attack surface. | OWASP A06, SLSA |
| CI/CD & supply-chain hardening | SHA-pinned GitHub Actions, `permissions: {}` default-deny, `persist-credentials: false`, CodeQL (`security-extended`), and Dependabot 7-day cooldown. | SLSA, OWASP A05 / A06 |

## Secrets & credentials handling

`msp-evidence` requires no cloud credentials. Ensure companion tool exports (`msp-snap`, `iam-blast`, etc.) are already redacted before bundling into `evidence-bundle.zip`.

## Known limits

- SHA-256 manifest detects post-bundle tampering only if the manifest hash itself is recorded or signed externally (no built-in asymmetric signature).
- Evidence bundles are not encrypted by default; distribute via encrypted channels.
- Control mappings reflect point-in-time local signals and ingested snapshots.

## Reporting a vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories rather than opening a public issue:

- **Private advisory:** https://github.com/Kaathihan/msp-evidence/security/advisories/new
