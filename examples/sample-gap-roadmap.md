# Compliance Gap & Remediation Roadmap — Acme Corp

- **Framework:** CIS Controls v8 (Implementation Group 1) (`cis-v8-ig1`)
- **Generated At:** `2026-12-01T19:43:34+00:00`
- **Collector Host:** `workstation-01.example.local` (Darwin 27.2.0 (arm64))

## Executive Summary

| Metric | Count |
| --- | ---: |
| Total Controls Evaluated | 12 |
| Passed | 2 |
| Failed (Action Required) | 1 |
| Manual Review (Missing / Inconclusive Evidence) | 9 |
| **Automated Readiness Score** | **16.7%** |

## Remediation Roadmap by Priority

### Critical Priority (3)

#### [MANUAL REVIEW] CIS-5.2: Enforce Multi-Factor Authentication (MFA) for All Accounts

- **Category:** 5. Account Management
- **Finding:** Missing required signal(s): iam_blast.mfa_enforced
- **Evidence Sources:** `none`
- **Recommended Remediation:** Enable Conditional Access / IdP MFA enforcement for 100% of users and block legacy auth.

#### [MANUAL REVIEW] CIS-5.4: Restrict Administrator Privileges

- **Category:** 5. Account Management
- **Finding:** No matching signals collected from: iam_blast.admin_mfa_enforced, iam_blast.least_privilege
- **Evidence Sources:** `none`
- **Recommended Remediation:** Separate daily user accounts from admin accounts and enforce MFA on all privileged roles.

#### [MANUAL REVIEW] CIS-11.3: Protect Recovery Data with Immutable or Offline Copies

- **Category:** 11. Data Recovery
- **Finding:** Missing required signal(s): restore_prove.immutable_backups
- **Evidence Sources:** `none`
- **Recommended Remediation:** Enable object-lock immutability or air-gapped vaulting on backup repositories.

### High Priority (6)

#### [MANUAL REVIEW] CIS-4.1: Establish and Maintain a Secure Configuration & Patch Process

- **Category:** 4. Secure Configuration of Enterprise Assets and Software
- **Finding:** [UNKNOWN] endpoint.os_patch_posture: Local offline check completed; verify latest vendor security patches are applied.
- **Evidence Sources:** `local_collector:os_posture`
- **Recommended Remediation:** Automate OS patch rings in RMM/MDM and remediate endpoints below 95% patch compliance.

#### [FAIL] CIS-4.4: Implement and Manage a Firewall on Servers and Endpoints

- **Category:** 4. Secure Configuration of Enterprise Assets and Software
- **Finding:** [FAIL] endpoint.firewall_enabled: Firewall is disabled. (State = 0)
- **Evidence Sources:** `local_collector:firewall`
- **Recommended Remediation:** Enable macOS Application Firewall / Windows Defender Firewall / UFW via configuration profile.

#### [MANUAL REVIEW] CIS-5.3: Disable Dormant Accounts

- **Category:** 5. Account Management
- **Finding:** Missing required signal(s): iam_blast.stale_accounts
- **Evidence Sources:** `none`
- **Recommended Remediation:** Audit iam-blast stale account findings and disable dormant identities in IdP/AD.

#### [MANUAL REVIEW] CIS-10.1: Deploy and Maintain Anti-Malware / EDR Software

- **Category:** 10. Malware Defenses
- **Finding:** Missing required signal(s): msp_snap.edr_active
- **Evidence Sources:** `none`
- **Recommended Remediation:** Deploy EDR agent via RMM across all managed endpoints and verify active telemetry.

#### [MANUAL REVIEW] CIS-11.2: Perform Automated, Encrypted Backups

- **Category:** 11. Data Recovery
- **Finding:** Missing required signal(s): restore_prove.backup_encrypted
- **Evidence Sources:** `none`
- **Recommended Remediation:** Configure automated daily backup jobs with AES-256 encryption enabled.

#### [MANUAL REVIEW] CIS-11.5: Test Data Recovery Regularly

- **Category:** 11. Data Recovery
- **Finding:** Missing required signal(s): restore_prove.restore_verified
- **Evidence Sources:** `none`
- **Recommended Remediation:** Schedule automated restore-prove verification drills at least quarterly and archive logs.

### Medium Priority (1)

#### [MANUAL REVIEW] CIS-9.5: Implement DMARC, SPF, and DKIM Email Authentication

- **Category:** 9. Email and Web Browser Protections
- **Finding:** Missing required signal(s): dns_flightcheck.spf_valid, dns_flightcheck.dmarc_enforced, dns_flightcheck.dkim_configured
- **Evidence Sources:** `none`
- **Recommended Remediation:** Publish valid SPF, enable DKIM signing, and set DMARC policy to p=quarantine or p=reject.

## Verified Passing Controls (2)

| Control ID | Title | Evidence Sources |
| --- | --- | --- |
| `CIS-1.1` | Establish and Maintain Detailed Enterprise Asset Inventory | `local_collector:os_posture` |
| `CIS-3.6` | Encrypt Data on End-User Devices | `local_collector:disk_encryption` |

## Evidence Artifact Integrity (SHA-256)

| Artifact ID | Path | Size (bytes) | SHA-256 |
| --- | --- | ---: | --- |
| `local-disk-encryption` | `artifacts/local-disk-encryption.json` | 167 | `210dcdf0024b66b00ab3b1b6ff4b2d17b07602b7c0c28ef4ad21ca9e19165426` |
| `local-firewall-status` | `artifacts/local-firewall-status.json` | 233 | `5bad290723aaaa27a4d745231e627970b7ef6032c8b37ee5f22c9464749a6cf1` |
| `local-os-posture` | `artifacts/local-os-posture.json` | 773 | `d60effe7bc6a25db01ac941f24a777c469333be1bb02fe9c3901b0070841f5fa` |
| `normalized-signals` | `artifacts/normalized-signals.json` | 3471 | `c4aed1b5fae543a68e6ac75b23c9bf7b1b18f0abcda8c856d36bdfb92d71638a` |
