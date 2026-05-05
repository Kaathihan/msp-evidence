"""Compliance framework definitions and signal-to-control evaluation engine."""

from __future__ import annotations

from msp_evidence.models import (
    ControlDefinition,
    ControlEvaluation,
    ControlStatus,
    EvidenceSignal,
    Priority,
)

FRAMEWORK_NAMES: dict[str, str] = {
    "cis-v8-ig1": "CIS Controls v8 (Implementation Group 1)",
    "hipaa-security": "HIPAA Security Rule (45 CFR Part 164)",
    "nist-csf-2": "NIST Cybersecurity Framework 2.0",
}

_CONTROLS: dict[str, tuple[ControlDefinition, ...]] = {
    "cis-v8-ig1": (
        ControlDefinition(
            control_id="CIS-1.1",
            framework="cis-v8-ig1",
            category="1. Inventory and Control of Enterprise Assets",
            title="Establish and Maintain Detailed Enterprise Asset Inventory",
            description="Maintain an accurate, up-to-date inventory of all enterprise assets connected to the infrastructure.",
            priority=Priority.MEDIUM,
            remediation="Deploy RMM/msp-snap discovery across all subnets and reconcile endpoint OS inventory weekly.",
            any_signals=("msp_snap.asset_inventory", "endpoint.os_inventory"),
        ),
        ControlDefinition(
            control_id="CIS-3.6",
            framework="cis-v8-ig1",
            category="3. Data Protection",
            title="Encrypt Data on End-User Devices",
            description="Enable full-disk encryption (FileVault, BitLocker, or LUKS) on all workstations and laptops.",
            priority=Priority.CRITICAL,
            remediation="Enforce FileVault (macOS) or BitLocker (Windows) via MDM policy and escrow recovery keys.",
            required_signals=("endpoint.disk_encryption",),
        ),
        ControlDefinition(
            control_id="CIS-4.1",
            framework="cis-v8-ig1",
            category="4. Secure Configuration of Enterprise Assets and Software",
            title="Establish and Maintain a Secure Configuration & Patch Process",
            description="Ensure operating systems are running supported releases with current security updates applied.",
            priority=Priority.HIGH,
            remediation="Automate OS patch rings in RMM/MDM and remediate endpoints below 95% patch compliance.",
            any_signals=("msp_snap.patch_compliance", "endpoint.os_patch_posture"),
        ),
        ControlDefinition(
            control_id="CIS-4.4",
            framework="cis-v8-ig1",
            category="4. Secure Configuration of Enterprise Assets and Software",
            title="Implement and Manage a Firewall on Servers and Endpoints",
            description="Enable host-based firewalls on all endpoints and servers with default-deny inbound rules.",
            priority=Priority.HIGH,
            remediation="Enable macOS Application Firewall / Windows Defender Firewall / UFW via configuration profile.",
            required_signals=("endpoint.firewall_enabled",),
        ),
        ControlDefinition(
            control_id="CIS-5.2",
            framework="cis-v8-ig1",
            category="5. Account Management",
            title="Enforce Multi-Factor Authentication (MFA) for All Accounts",
            description="Require phishing-resistant or app-based MFA for all user and remote access accounts.",
            priority=Priority.CRITICAL,
            remediation="Enable Conditional Access / IdP MFA enforcement for 100% of users and block legacy auth.",
            required_signals=("iam_blast.mfa_enforced",),
        ),
        ControlDefinition(
            control_id="CIS-5.3",
            framework="cis-v8-ig1",
            category="5. Account Management",
            title="Disable Dormant Accounts",
            description="Automatically disable or delete user accounts after 45 days of inactivity.",
            priority=Priority.HIGH,
            remediation="Audit iam-blast stale account findings and disable dormant identities in IdP/AD.",
            required_signals=("iam_blast.stale_accounts",),
        ),
        ControlDefinition(
            control_id="CIS-5.4",
            framework="cis-v8-ig1",
            category="5. Account Management",
            title="Restrict Administrator Privileges",
            description="Enforce MFA on privileged accounts and limit administrative privileges to least privilege.",
            priority=Priority.CRITICAL,
            remediation="Separate daily user accounts from admin accounts and enforce MFA on all privileged roles.",
            any_signals=("iam_blast.admin_mfa_enforced", "iam_blast.least_privilege"),
        ),
        ControlDefinition(
            control_id="CIS-9.5",
            framework="cis-v8-ig1",
            category="9. Email and Web Browser Protections",
            title="Implement DMARC, SPF, and DKIM Email Authentication",
            description="Protect organizational domains against spoofing and phishing with SPF, DKIM, and enforcing DMARC.",
            priority=Priority.MEDIUM,
            remediation="Publish valid SPF, enable DKIM signing, and set DMARC policy to p=quarantine or p=reject.",
            required_signals=(
                "dns_flightcheck.spf_valid",
                "dns_flightcheck.dmarc_enforced",
                "dns_flightcheck.dkim_configured",
            ),
        ),
        ControlDefinition(
            control_id="CIS-10.1",
            framework="cis-v8-ig1",
            category="10. Malware Defenses",
            title="Deploy and Maintain Anti-Malware / EDR Software",
            description="Deploy centrally managed anti-malware/EDR agents across all enterprise endpoints.",
            priority=Priority.HIGH,
            remediation="Deploy EDR agent via RMM across all managed endpoints and verify active telemetry.",
            required_signals=("msp_snap.edr_active",),
        ),
        ControlDefinition(
            control_id="CIS-11.2",
            framework="cis-v8-ig1",
            category="11. Data Recovery",
            title="Perform Automated, Encrypted Backups",
            description="Perform automated backups of in-scope systems with encryption at rest enabled.",
            priority=Priority.HIGH,
            remediation="Configure automated daily backup jobs with AES-256 encryption enabled.",
            required_signals=("restore_prove.backup_encrypted",),
        ),
        ControlDefinition(
            control_id="CIS-11.3",
            framework="cis-v8-ig1",
            category="11. Data Recovery",
            title="Protect Recovery Data with Immutable or Offline Copies",
            description="Maintain at least one immutable, air-gapped, or isolated backup copy.",
            priority=Priority.CRITICAL,
            remediation="Enable object-lock immutability or air-gapped vaulting on backup repositories.",
            required_signals=("restore_prove.immutable_backups",),
        ),
        ControlDefinition(
            control_id="CIS-11.5",
            framework="cis-v8-ig1",
            category="11. Data Recovery",
            title="Test Data Recovery Regularly",
            description="Perform periodic automated or documented restore tests to verify RPO/RTO compliance.",
            priority=Priority.HIGH,
            remediation="Schedule automated restore-prove verification drills at least quarterly and archive logs.",
            required_signals=("restore_prove.restore_verified",),
        ),
    ),
    "hipaa-security": (
        ControlDefinition(
            control_id="HIPAA-164.308(a)(5)(ii)(B)",
            framework="hipaa-security",
            category="Administrative Safeguards",
            title="Protection from Malicious Software",
            description="Implement procedures for guarding against, detecting, and reporting malicious software.",
            priority=Priority.HIGH,
            remediation="Ensure managed EDR/anti-malware is active on all endpoints handling ePHI.",
            required_signals=("msp_snap.edr_active",),
        ),
        ControlDefinition(
            control_id="HIPAA-164.308(a)(7)(ii)(A)",
            framework="hipaa-security",
            category="Administrative Safeguards - Contingency Plan",
            title="Data Backup Plan and Restore Testing",
            description="Establish and implement procedures to create and maintain retrievable exact copies of ePHI.",
            priority=Priority.CRITICAL,
            remediation="Enable immutable backups and run documented restore-prove verification tests.",
            required_signals=("restore_prove.restore_verified", "restore_prove.immutable_backups"),
        ),
        ControlDefinition(
            control_id="HIPAA-164.312(a)(2)(iv)",
            framework="hipaa-security",
            category="Technical Safeguards - Access Control",
            title="Encryption and Decryption of ePHI at Rest",
            description="Implement a mechanism to encrypt and decrypt electronic protected health information.",
            priority=Priority.CRITICAL,
            remediation="Enforce full-disk encryption on all endpoints and encryption at rest on all backup targets.",
            required_signals=("endpoint.disk_encryption", "restore_prove.backup_encrypted"),
        ),
        ControlDefinition(
            control_id="HIPAA-164.312(d)",
            framework="hipaa-security",
            category="Technical Safeguards - Authentication",
            title="Person or Entity Authentication (MFA)",
            description="Implement procedures to verify that a person or entity seeking access to ePHI is the one claimed.",
            priority=Priority.CRITICAL,
            remediation="Enforce MFA for all standard and privileged accounts accessing ePHI systems.",
            required_signals=("iam_blast.mfa_enforced", "iam_blast.admin_mfa_enforced"),
        ),
        ControlDefinition(
            control_id="HIPAA-164.312(e)(1)",
            framework="hipaa-security",
            category="Technical Safeguards - Transmission Security",
            title="Transmission Security & Host Firewall Controls",
            description="Implement technical security measures to guard against unauthorized access to ePHI transmitted over networks.",
            priority=Priority.HIGH,
            remediation="Enable host firewalls and enforce DMARC/SPF email authentication.",
            required_signals=("endpoint.firewall_enabled", "dns_flightcheck.dmarc_enforced"),
        ),
    ),
    "nist-csf-2": (
        ControlDefinition(
            control_id="NIST-ID.AM-01",
            framework="nist-csf-2",
            category="Identify (ID.AM)",
            title="Asset Management - Hardware & OS Inventory",
            description="Inventories of hardware managed by the organization are maintained.",
            priority=Priority.MEDIUM,
            remediation="Maintain automated RMM/msp-snap hardware and OS inventory across all sites.",
            any_signals=("msp_snap.asset_inventory", "endpoint.os_inventory"),
        ),
        ControlDefinition(
            control_id="NIST-PR.AA-01",
            framework="nist-csf-2",
            category="Protect (PR.AA)",
            title="Identity Management, Authentication, and Access Control",
            description="Identities and credentials for authorized users are managed, verified, and protected with MFA.",
            priority=Priority.CRITICAL,
            remediation="Enforce MFA across all identities and disable dormant accounts promptly.",
            required_signals=("iam_blast.mfa_enforced", "iam_blast.stale_accounts"),
        ),
        ControlDefinition(
            control_id="NIST-PR.DS-01",
            framework="nist-csf-2",
            category="Protect (PR.DS)",
            title="Data Security - Protection of Data-at-Rest",
            description="The confidentiality, integrity, and availability of data-at-rest are protected.",
            priority=Priority.CRITICAL,
            remediation="Enable full-disk encryption on endpoints and encrypt all backup repositories.",
            required_signals=("endpoint.disk_encryption", "restore_prove.backup_encrypted"),
        ),
        ControlDefinition(
            control_id="NIST-PR.PS-01",
            framework="nist-csf-2",
            category="Protect (PR.PS)",
            title="Platform Security - Host Firewall & Patch Configuration",
            description="Configuration management practices and host firewalls are applied to software and platforms.",
            priority=Priority.HIGH,
            remediation="Enable host-based firewalls and maintain >= 95% OS patch compliance.",
            required_signals=("endpoint.firewall_enabled",),
            any_signals=("msp_snap.patch_compliance", "endpoint.os_patch_posture"),
        ),
        ControlDefinition(
            control_id="NIST-DE.CM-09",
            framework="nist-csf-2",
            category="Detect (DE.CM)",
            title="Continuous Monitoring - Malware & EDR Telemetry",
            description="Computing hardware and software, runtime environments, and their data are monitored.",
            priority=Priority.HIGH,
            remediation="Verify active EDR/anti-malware agents across 100% of managed endpoints.",
            required_signals=("msp_snap.edr_active",),
        ),
        ControlDefinition(
            control_id="NIST-RC.RP-03",
            framework="nist-csf-2",
            category="Recover (RC.RP)",
            title="Incident Recovery - Backup Integrity & Restore Verification",
            description="The integrity of backups and other restoration assets is verified before using them for restoration.",
            priority=Priority.CRITICAL,
            remediation="Enable immutable backup storage and automate periodic restore-prove verification.",
            required_signals=("restore_prove.restore_verified", "restore_prove.immutable_backups"),
        ),
    ),
}


def list_frameworks() -> list[tuple[str, str]]:
    """Return available (framework_id, display_name) pairs."""
    return [(fid, FRAMEWORK_NAMES[fid]) for fid in _CONTROLS]


def get_framework_controls(framework: str) -> tuple[ControlDefinition, ...]:
    """Return control definitions for a supported framework."""
    if framework not in _CONTROLS:
        supported = ", ".join(sorted(_CONTROLS))
        raise ValueError(f"Unsupported framework '{framework}'. Supported: {supported}")
    return _CONTROLS[framework]


def evaluate_controls(
    framework: str,
    signals: list[EvidenceSignal],
) -> list[ControlEvaluation]:
    """Evaluate all controls in a framework against normalized evidence signals."""
    controls = get_framework_controls(framework)
    signal_map: dict[str, list[EvidenceSignal]] = {}
    for sig in signals:
        signal_map.setdefault(sig.key, []).append(sig)

    evaluations: list[ControlEvaluation] = []
    for ctrl in controls:
        matched_signals: list[EvidenceSignal] = []
        missing_required: list[str] = []

        for req_key in ctrl.required_signals:
            if req_key in signal_map:
                matched_signals.extend(signal_map[req_key])
            else:
                missing_required.append(req_key)

        any_matched: list[EvidenceSignal] = []
        for any_key in ctrl.any_signals:
            if any_key in signal_map:
                any_matched.extend(signal_map[any_key])
        matched_signals.extend(any_matched)

        failed_sigs = [s for s in matched_signals if s.passed is False]
        passed_sigs = [s for s in matched_signals if s.passed is True]
        unknown_sigs = [s for s in matched_signals if s.passed is None]

        if failed_sigs:
            status = ControlStatus.FAIL
        elif missing_required or unknown_sigs:
            status = ControlStatus.MANUAL_REVIEW
        elif ctrl.any_signals and not any_matched:
            status = ControlStatus.MANUAL_REVIEW
        elif passed_sigs:
            status = ControlStatus.PASS
        else:
            status = ControlStatus.MANUAL_REVIEW

        rationale_parts: list[str] = []
        for s in matched_signals:
            state = "PASS" if s.passed is True else ("FAIL" if s.passed is False else "UNKNOWN")
            rationale_parts.append(f"[{state}] {s.key}: {s.details or s.value}")
        if missing_required:
            rationale_parts.append(
                "Missing required signal(s): " + ", ".join(missing_required)
            )
        if ctrl.any_signals and not any_matched:
            rationale_parts.append(
                "No matching signals collected from: " + ", ".join(ctrl.any_signals)
            )

        evidence_refs = sorted({s.source for s in matched_signals})
        signal_keys = sorted({s.key for s in matched_signals})

        evaluations.append(
            ControlEvaluation(
                control_id=ctrl.control_id,
                framework=ctrl.framework,
                category=ctrl.category,
                title=ctrl.title,
                status=status,
                priority=ctrl.priority,
                rationale=" | ".join(rationale_parts) if rationale_parts else "No evidence collected.",
                remediation=ctrl.remediation,
                evidence_refs=evidence_refs,
                signal_keys=signal_keys,
            )
        )

    return evaluations
