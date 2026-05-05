"""Read-only local system collectors and external vendor JSON ingestors."""

from __future__ import annotations

import json
import platform
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from msp_evidence.models import EvidenceSignal, utc_now_iso

CommandRunner = Callable[[list[str], int], subprocess.CompletedProcess[str]]


def default_command_runner(cmd: list[str], timeout: int = 5) -> subprocess.CompletedProcess[str]:
    """Execute a read-only local command safely with a timeout."""
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


@dataclass(slots=True)
class CollectionResult:
    """Container for collected signals and raw artifact payloads."""

    signals: list[EvidenceSignal]
    raw_artifacts: dict[str, dict[str, Any]]


def _run_safe(
    cmd: list[str],
    runner: CommandRunner,
    timeout: int = 5,
) -> tuple[int | None, str, str, str | None]:
    """Run a command and return (returncode, stdout, stderr, error_message)."""
    try:
        proc = runner(cmd, timeout)
        return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip(), None
    except FileNotFoundError:
        return None, "", "", f"Command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return None, "", "", f"Command timed out after {timeout}s: {' '.join(cmd)}"
    except OSError as exc:
        return None, "", "", f"OS error running {cmd[0]}: {exc}"


def collect_disk_encryption(
    runner: CommandRunner = default_command_runner,
    system_name: str | None = None,
) -> tuple[EvidenceSignal, dict[str, Any]]:
    """Collect read-only full-disk encryption status for the local endpoint."""
    system = system_name or platform.system()
    collected_at = utc_now_iso()
    passed: bool | None = None
    value: str = "unknown"
    details: str = ""
    raw: dict[str, Any] = {"os": system, "collected_at": collected_at}

    if system == "Darwin":
        rc, out, err, run_err = _run_safe(["fdesetup", "status"], runner)
        raw.update({"command": "fdesetup status", "returncode": rc, "stdout": out, "stderr": err})
        if run_err:
            details = run_err
        elif "FileVault is On" in out:
            passed = True
            value = "enabled"
            details = out
        elif "FileVault is Off" in out:
            passed = False
            value = "disabled"
            details = out
        else:
            passed = None
            value = "unknown"
            details = out or err or f"Unexpected fdesetup output (rc={rc})"

    elif system == "Linux":
        rc, out, err, run_err = _run_safe(["lsblk", "-o", "NAME,TYPE,FSTYPE", "-J"], runner)
        raw.update({"command": "lsblk -o NAME,TYPE,FSTYPE -J", "returncode": rc, "stdout": out, "stderr": err})
        if not run_err and rc == 0 and out:
            lowered = out.lower()
            if '"crypt"' in lowered or "crypto_luks" in lowered:
                passed = True
                value = "enabled"
                details = "Encrypted LUKS/dm-crypt block device detected via lsblk."
            else:
                passed = False
                value = "disabled"
                details = "No encrypted LUKS/dm-crypt block devices detected via lsblk."
        else:
            crypttab = Path("/etc/crypttab")
            if crypttab.exists():
                content = crypttab.read_text(encoding="utf-8", errors="ignore")
                active_lines = [ln for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#")]
                if active_lines:
                    passed = True
                    value = "enabled"
                    details = f"Found {len(active_lines)} active entry(ies) in /etc/crypttab."
                else:
                    passed = None
                    value = "unknown"
                    details = "/etc/crypttab exists but has no active encrypted volumes."
            else:
                passed = None
                value = "unknown"
                details = run_err or err or "Unable to determine Linux disk encryption status."

    elif system == "Windows":
        rc, out, err, run_err = _run_safe(["manage-bde", "-status"], runner)
        raw.update({"command": "manage-bde -status", "returncode": rc, "stdout": out, "stderr": err})
        if run_err:
            details = run_err
        elif "Protection On" in out:
            passed = True
            value = "enabled"
            details = "BitLocker Protection On detected."
        elif "Protection Off" in out:
            passed = False
            value = "disabled"
            details = "BitLocker Protection Off detected."
        else:
            passed = None
            value = "unknown"
            details = out or err or "Unable to determine BitLocker status."

    else:
        details = f"Unsupported OS for automated disk encryption check: {system}"

    signal = EvidenceSignal(
        source="local_collector:disk_encryption",
        category="data_protection",
        key="endpoint.disk_encryption",
        value=value,
        passed=passed,
        details=details,
        raw_data=raw,
        collected_at=collected_at,
    )
    return signal, raw


def collect_firewall_status(
    runner: CommandRunner = default_command_runner,
    system_name: str | None = None,
) -> tuple[EvidenceSignal, dict[str, Any]]:
    """Collect read-only host firewall status for the local endpoint."""
    system = system_name or platform.system()
    collected_at = utc_now_iso()
    passed: bool | None = None
    value: str = "unknown"
    details: str = ""
    raw: dict[str, Any] = {"os": system, "collected_at": collected_at}

    if system == "Darwin":
        cmd = ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]
        rc, out, err, run_err = _run_safe(cmd, runner)
        raw.update({"command": " ".join(cmd), "returncode": rc, "stdout": out, "stderr": err})
        lowered = out.lower()
        if run_err:
            details = run_err
        elif "enabled" in lowered or "state = 1" in lowered or "state = 2" in lowered:
            passed = True
            value = "enabled"
            details = out
        elif "disabled" in lowered or "state = 0" in lowered:
            passed = False
            value = "disabled"
            details = out
        else:
            passed = None
            value = "unknown"
            details = out or err or f"Unable to parse macOS firewall state (rc={rc})"

    elif system == "Linux":
        for cmd in (["ufw", "status"], ["firewall-cmd", "--state"], ["nft", "list", "ruleset"]):
            rc, out, err, run_err = _run_safe(cmd, runner)
            raw[cmd[0]] = {"returncode": rc, "stdout": out[:500], "stderr": err, "error": run_err}
            if run_err:
                continue
            lowered = out.lower()
            if cmd[0] == "ufw" and "status: active" in lowered:
                passed = True
                value = "enabled"
                details = "UFW firewall is active."
                break
            if cmd[0] == "ufw" and "status: inactive" in lowered:
                passed = False
                value = "disabled"
                details = "UFW firewall is inactive."
                break
            if cmd[0] == "firewall-cmd" and "running" in lowered:
                passed = True
                value = "enabled"
                details = "firewalld is running."
                break
            if cmd[0] == "nft" and rc == 0 and out:
                passed = True
                value = "enabled"
                details = "nftables ruleset is present."
                break
        if not details:
            details = "Could not verify Linux firewall status without elevated privileges or supported tool."

    elif system == "Windows":
        cmd = ["netsh", "advfirewall", "show", "allprofiles", "state"]
        rc, out, err, run_err = _run_safe(cmd, runner)
        raw.update({"command": " ".join(cmd), "returncode": rc, "stdout": out, "stderr": err})
        if run_err:
            details = run_err
        elif "ON" in out and "OFF" not in out:
            passed = True
            value = "enabled"
            details = "Windows Defender Firewall is ON for all profiles."
        elif "OFF" in out:
            passed = False
            value = "disabled"
            details = "One or more Windows Defender Firewall profiles are OFF."
        else:
            passed = None
            value = "unknown"
            details = out or err or "Unable to parse Windows firewall state."

    else:
        details = f"Unsupported OS for automated firewall check: {system}"

    signal = EvidenceSignal(
        source="local_collector:firewall",
        category="secure_configuration",
        key="endpoint.firewall_enabled",
        value=value,
        passed=passed,
        details=details,
        raw_data=raw,
        collected_at=collected_at,
    )
    return signal, raw


def collect_os_posture(
    runner: CommandRunner = default_command_runner,
    system_name: str | None = None,
) -> tuple[list[EvidenceSignal], dict[str, Any]]:
    """Collect read-only OS version, inventory, and local patch posture."""
    system = system_name or platform.system()
    collected_at = utc_now_iso()
    hostname = platform.node() or "unknown-host"
    arch = platform.machine() or "unknown-arch"
    release = platform.release()
    version = platform.version()

    raw: dict[str, Any] = {
        "os": system,
        "hostname": hostname,
        "architecture": arch,
        "release": release,
        "version": version,
        "collected_at": collected_at,
    }

    os_pretty = f"{system} {release}".strip()
    patch_passed: bool | None = None
    patch_value: str = "manual_verification_required"
    patch_details: str = "Local offline check completed; verify latest vendor security patches are applied."

    if system == "Darwin":
        rc, out, err, run_err = _run_safe(["sw_vers"], runner)
        raw["sw_vers"] = {"returncode": rc, "stdout": out, "stderr": err, "error": run_err}
        if rc == 0 and out:
            parsed: dict[str, str] = {}
            for line in out.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    parsed[k.strip()] = v.strip()
            raw["sw_vers_parsed"] = parsed
            prod = parsed.get("ProductName", "macOS")
            ver = parsed.get("ProductVersion", release)
            build = parsed.get("BuildVersion", "")
            os_pretty = f"{prod} {ver} ({build})".strip()

        rc_upd, out_upd, err_upd, err_run_upd = _run_safe(
            ["defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "LastRecommendedUpdatesAvailable"],
            runner,
        )
        raw["software_update_cache"] = {
            "returncode": rc_upd,
            "stdout": out_upd,
            "stderr": err_upd,
            "error": err_run_upd,
        }
        if rc_upd == 0 and out_upd.isdigit():
            pending = int(out_upd)
            if pending == 0:
                patch_passed = True
                patch_value = "up_to_date"
                patch_details = "macOS SoftwareUpdate cache reports 0 recommended updates pending."
            else:
                patch_passed = False
                patch_value = f"{pending}_updates_pending"
                patch_details = f"macOS SoftwareUpdate cache reports {pending} recommended update(s) pending."

    elif system == "Linux":
        os_release = Path("/etc/os-release")
        if os_release.exists():
            lines = os_release.read_text(encoding="utf-8", errors="ignore").splitlines()
            kv = {}
            for line in lines:
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    kv[k.strip()] = v.strip().strip('"')
            raw["os_release"] = kv
            os_pretty = kv.get("PRETTY_NAME", os_pretty)

    inventory_signal = EvidenceSignal(
        source="local_collector:os_posture",
        category="asset_inventory",
        key="endpoint.os_inventory",
        value=os_pretty,
        passed=bool(hostname and os_pretty),
        details=f"Host={hostname}, OS={os_pretty}, Arch={arch}",
        raw_data=raw,
        collected_at=collected_at,
    )
    patch_signal = EvidenceSignal(
        source="local_collector:os_posture",
        category="vulnerability_management",
        key="endpoint.os_patch_posture",
        value=patch_value,
        passed=patch_passed,
        details=patch_details,
        raw_data=raw,
        collected_at=collected_at,
    )
    return [inventory_signal, patch_signal], raw


def _bool_from_any(val: Any) -> bool | None:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in {"true", "yes", "pass", "passed", "ok", "enabled", "active", "enforced", "verified"}:
            return True
        if low in {"false", "no", "fail", "failed", "disabled", "inactive", "missing", "none"}:
            return False
    return None


def _normalize_msp_snap(payload: dict[str, Any], collected_at: str) -> list[EvidenceSignal]:
    signals: list[EvidenceSignal] = []
    if "asset_inventory_complete" in payload or "endpoints" in payload:
        complete = _bool_from_any(payload.get("asset_inventory_complete"))
        endpoints = payload.get("endpoints")
        if complete is None and isinstance(endpoints, list):
            complete = len(endpoints) > 0
        signals.append(
            EvidenceSignal(
                source="external:msp-snap",
                category="asset_inventory",
                key="msp_snap.asset_inventory",
                value=len(endpoints) if isinstance(endpoints, list) else payload.get("asset_inventory_complete"),
                passed=complete,
                details=str(payload.get("summary", "MSP-Snap endpoint inventory snapshot ingested.")),
                raw_data=payload,
                collected_at=collected_at,
            )
        )
    if "edr_active" in payload or "av_enabled" in payload:
        edr = _bool_from_any(payload.get("edr_active", payload.get("av_enabled")))
        signals.append(
            EvidenceSignal(
                source="external:msp-snap",
                category="malware_defenses",
                key="msp_snap.edr_active",
                value=edr,
                passed=edr,
                details="EDR/Antivirus protection status from msp-snap.",
                raw_data=payload,
                collected_at=collected_at,
            )
        )
    if "patch_compliance_pct" in payload:
        pct = float(payload["patch_compliance_pct"])
        signals.append(
            EvidenceSignal(
                source="external:msp-snap",
                category="vulnerability_management",
                key="msp_snap.patch_compliance",
                value=pct,
                passed=pct >= 95.0,
                details=f"Fleet patch compliance reported at {pct:.1f}% (target >= 95%).",
                raw_data=payload,
                collected_at=collected_at,
            )
        )
    return signals


def _normalize_dns_flightcheck(payload: dict[str, Any], collected_at: str) -> list[EvidenceSignal]:
    signals: list[EvidenceSignal] = []
    domain = payload.get("domain", "primary-domain")
    mappings = [
        ("spf_valid", "dns_flightcheck.spf_valid", "SPF record validation"),
        ("dmarc_enforced", "dns_flightcheck.dmarc_enforced", "DMARC enforcement policy"),
        ("dkim_configured", "dns_flightcheck.dkim_configured", "DKIM signing configuration"),
        ("dnssec_enabled", "dns_flightcheck.dnssec_enabled", "DNSSEC signing"),
    ]
    for field_name, sig_key, label in mappings:
        if field_name in payload:
            passed = _bool_from_any(payload[field_name])
            signals.append(
                EvidenceSignal(
                    source="external:dns-flightcheck",
                    category="email_and_dns_security",
                    key=sig_key,
                    value=payload[field_name],
                    passed=passed,
                    details=f"{label} for {domain}: {payload[field_name]}",
                    raw_data=payload,
                    collected_at=collected_at,
                )
            )
    return signals


def _normalize_iam_blast(payload: dict[str, Any], collected_at: str) -> list[EvidenceSignal]:
    signals: list[EvidenceSignal] = []
    if "mfa_enforced" in payload:
        mfa = _bool_from_any(payload["mfa_enforced"])
        signals.append(
            EvidenceSignal(
                source="external:iam-blast",
                category="account_management",
                key="iam_blast.mfa_enforced",
                value=payload["mfa_enforced"],
                passed=mfa,
                details=f"MFA enforcement status: {payload['mfa_enforced']}",
                raw_data=payload,
                collected_at=collected_at,
            )
        )
    if "admin_mfa_enforced" in payload:
        admin_mfa = _bool_from_any(payload["admin_mfa_enforced"])
        signals.append(
            EvidenceSignal(
                source="external:iam-blast",
                category="access_control",
                key="iam_blast.admin_mfa_enforced",
                value=payload["admin_mfa_enforced"],
                passed=admin_mfa,
                details=f"Privileged admin MFA enforcement: {payload['admin_mfa_enforced']}",
                raw_data=payload,
                collected_at=collected_at,
            )
        )
    if "stale_accounts_count" in payload:
        count = int(payload["stale_accounts_count"])
        signals.append(
            EvidenceSignal(
                source="external:iam-blast",
                category="account_management",
                key="iam_blast.stale_accounts",
                value=count,
                passed=(count == 0),
                details=f"Detected {count} stale/dormant user account(s).",
                raw_data=payload,
                collected_at=collected_at,
            )
        )
    if "excessive_privileges_count" in payload:
        count = int(payload["excessive_privileges_count"])
        signals.append(
            EvidenceSignal(
                source="external:iam-blast",
                category="access_control",
                key="iam_blast.least_privilege",
                value=count,
                passed=(count == 0),
                details=f"Detected {count} account(s) with excessive/unreviewed privileges.",
                raw_data=payload,
                collected_at=collected_at,
            )
        )
    return signals


def _normalize_restore_prove(payload: dict[str, Any], collected_at: str) -> list[EvidenceSignal]:
    signals: list[EvidenceSignal] = []
    if "restore_verified" in payload:
        verified = _bool_from_any(payload["restore_verified"])
        signals.append(
            EvidenceSignal(
                source="external:restore-prove",
                category="data_recovery",
                key="restore_prove.restore_verified",
                value=payload["restore_verified"],
                passed=verified,
                details=f"Automated restore verification: {payload['restore_verified']} (last tested: {payload.get('last_restore_tested', 'unknown')})",
                raw_data=payload,
                collected_at=collected_at,
            )
        )
    if "immutable_backups" in payload:
        immutable = _bool_from_any(payload["immutable_backups"])
        signals.append(
            EvidenceSignal(
                source="external:restore-prove",
                category="data_recovery",
                key="restore_prove.immutable_backups",
                value=payload["immutable_backups"],
                passed=immutable,
                details=f"Immutable/offline backup protection: {payload['immutable_backups']}",
                raw_data=payload,
                collected_at=collected_at,
            )
        )
    if "backup_encrypted" in payload:
        encrypted = _bool_from_any(payload["backup_encrypted"])
        signals.append(
            EvidenceSignal(
                source="external:restore-prove",
                category="data_protection",
                key="restore_prove.backup_encrypted",
                value=payload["backup_encrypted"],
                passed=encrypted,
                details=f"Backup encryption at rest: {payload['backup_encrypted']}",
                raw_data=payload,
                collected_at=collected_at,
            )
        )
    return signals


_VENDOR_NORMALIZERS: dict[str, Callable[[dict[str, Any], str], list[EvidenceSignal]]] = {
    "msp-snap": _normalize_msp_snap,
    "msp_snap": _normalize_msp_snap,
    "dns-flightcheck": _normalize_dns_flightcheck,
    "dns_flightcheck": _normalize_dns_flightcheck,
    "iam-blast": _normalize_iam_blast,
    "iam_blast": _normalize_iam_blast,
    "restore-prove": _normalize_restore_prove,
    "restore_prove": _normalize_restore_prove,
}


def ingest_external_inputs(inputs_path: Path) -> CollectionResult:
    """Ingest exported JSON signals from MSP ecosystem tools."""
    raw_text = inputs_path.read_text(encoding="utf-8")
    data = json.loads(raw_text)
    collected_at = utc_now_iso()
    signals: list[EvidenceSignal] = []
    raw_artifacts: dict[str, dict[str, Any]] = {}

    if isinstance(data, dict):
        # Support either top-level tool keys or nested {"tools": {...}}
        tool_map = data.get("tools") if isinstance(data.get("tools"), dict) else data
        for key, payload in tool_map.items():
            if key in _VENDOR_NORMALIZERS and isinstance(payload, dict):
                signals.extend(_VENDOR_NORMALIZERS[key](payload, collected_at))
                canonical = key.replace("_", "-")
                raw_artifacts[f"input-{canonical}"] = payload
            elif key == "signals" and isinstance(payload, list):
                for item in payload:
                    if isinstance(item, dict) and "key" in item:
                        signals.append(
                            EvidenceSignal(
                                source=str(item.get("source", "external:custom")),
                                category=str(item.get("category", "custom")),
                                key=str(item["key"]),
                                value=item.get("value"),
                                passed=_bool_from_any(item.get("passed")),
                                details=str(item.get("details", "")),
                                raw_data=item,
                                collected_at=collected_at,
                            )
                        )
                raw_artifacts["input-custom-signals"] = {"signals": payload}
    elif isinstance(data, list):
        for idx, entry in enumerate(data):
            if isinstance(entry, dict):
                tool_name = str(entry.get("tool", f"tool-{idx}"))
                payload = entry.get("data", entry)
                if tool_name in _VENDOR_NORMALIZERS and isinstance(payload, dict):
                    signals.extend(_VENDOR_NORMALIZERS[tool_name](payload, collected_at))
                    raw_artifacts[f"input-{tool_name.replace('_', '-')}"] = payload

    return CollectionResult(signals=signals, raw_artifacts=raw_artifacts)


def collect_all(
    inputs_path: Path | None = None,
    runner: CommandRunner = default_command_runner,
    system_name: str | None = None,
) -> CollectionResult:
    """Run all read-only local collectors and optionally ingest external JSON inputs."""
    signals: list[EvidenceSignal] = []
    raw_artifacts: dict[str, dict[str, Any]] = {}

    enc_sig, enc_raw = collect_disk_encryption(runner=runner, system_name=system_name)
    signals.append(enc_sig)
    raw_artifacts["local-disk-encryption"] = enc_raw

    fw_sig, fw_raw = collect_firewall_status(runner=runner, system_name=system_name)
    signals.append(fw_sig)
    raw_artifacts["local-firewall-status"] = fw_raw

    os_sigs, os_raw = collect_os_posture(runner=runner, system_name=system_name)
    signals.extend(os_sigs)
    raw_artifacts["local-os-posture"] = os_raw

    if inputs_path is not None:
        ext = ingest_external_inputs(inputs_path)
        signals.extend(ext.signals)
        raw_artifacts.update(ext.raw_artifacts)

    return CollectionResult(signals=signals, raw_artifacts=raw_artifacts)
