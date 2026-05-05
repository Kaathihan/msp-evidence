"""Core data models for msp-evidence."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class ControlStatus(str, Enum):
    """Evaluation status for a compliance control."""

    PASS = "pass"
    FAIL = "fail"
    MANUAL_REVIEW = "manual_review"


class Priority(str, Enum):
    """Remediation priority for failed or manual-review controls."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


PRIORITY_ORDER: dict[Priority, int] = {
    Priority.CRITICAL: 0,
    Priority.HIGH: 1,
    Priority.MEDIUM: 2,
    Priority.LOW: 3,
}


@dataclass(slots=True)
class EvidenceSignal:
    """Normalized compliance signal emitted by a local collector or external tool."""

    source: str
    category: str
    key: str
    value: Any
    passed: bool | None = None
    details: str = ""
    raw_data: dict[str, Any] = field(default_factory=dict)
    collected_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ArtifactRecord:
    """Metadata and cryptographic integrity record for a collected artifact."""

    artifact_id: str
    filename: str
    relative_path: str
    source: str
    sha256: str
    size_bytes: int
    collected_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ControlDefinition:
    """Static definition of a compliance control in a framework."""

    control_id: str
    framework: str
    category: str
    title: str
    description: str
    priority: Priority
    remediation: str
    required_signals: tuple[str, ...] = ()
    any_signals: tuple[str, ...] = ()


@dataclass(slots=True)
class ControlEvaluation:
    """Evaluation result of a compliance control against collected signals."""

    control_id: str
    framework: str
    category: str
    title: str
    status: ControlStatus
    priority: Priority
    rationale: str
    remediation: str
    evidence_refs: list[str] = field(default_factory=list)
    signal_keys: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        data["priority"] = self.priority.value
        return data


@dataclass(slots=True)
class EvidenceManifest:
    """Top-level manifest describing an evidence collection run."""

    schema_version: str
    client: str
    framework: str
    framework_name: str
    generated_at: str
    hostname: str
    os_platform: str
    summary: dict[str, int]
    controls: list[ControlEvaluation]
    artifacts: list[ArtifactRecord]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "client": self.client,
            "framework": self.framework,
            "framework_name": self.framework_name,
            "generated_at": self.generated_at,
            "hostname": self.hostname,
            "os_platform": self.os_platform,
            "summary": self.summary,
            "controls": [c.to_dict() for c in self.controls],
            "artifacts": [a.to_dict() for a in self.artifacts],
        }
