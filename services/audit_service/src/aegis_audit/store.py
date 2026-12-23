"""Durable JSONL audit store and timeline query layer for AEGIS."""

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from aegis_policy.models import AuditEvent


class AuditRecord(BaseModel):
    """Full end-to-end audit timeline entry combining policy decision and execution outcome."""

    model_config = ConfigDict(extra="forbid")

    record_id: str = Field(min_length=1)
    correlation_id: str = Field(min_length=1)
    timestamp: datetime
    policy_event: AuditEvent
    execution_status: Literal["EXECUTED", "BLOCKED", "PENDING_APPROVAL", "FAILED_CLOSED"]
    execution_result: dict[str, Any] | None = None


class SecurityAlert(BaseModel):
    """Security alert emitted on gateway bypass or tool manifest tampering."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(min_length=1)
    timestamp: datetime
    alert_type: Literal["GATEWAY_BYPASS_ATTEMPT", "TOOL_MANIFEST_CHANGED"]
    severity: Literal["HIGH", "CRITICAL"]
    actor_id: str
    detail: str
    remediation: str


class AuditStore:
    """Append-only durable audit store backed by JSONL (or in-memory if path is None)."""

    def __init__(self, log_path: Path | None = None, available: bool = True):
        self.log_path = log_path
        self.available = available
        self._records: list[AuditRecord] = []
        self._alerts: list[SecurityAlert] = []
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def record_decision(
        self,
        *,
        policy_event: AuditEvent,
        execution_status: Literal["EXECUTED", "BLOCKED", "PENDING_APPROVAL", "FAILED_CLOSED"],
        execution_result: dict[str, Any] | None = None,
    ) -> AuditRecord:
        """Persist an audit record; raises RuntimeError if durable storage is unavailable."""
        if not self.available:
            raise RuntimeError("Durable audit storage is unavailable.")

        record = AuditRecord(
            record_id=f"aud_{uuid.uuid4().hex[:12]}",
            correlation_id=policy_event.correlation_id,
            timestamp=datetime.now(timezone.utc),
            policy_event=policy_event,
            execution_status=execution_status,
            execution_result=execution_result,
        )
        if self.log_path is not None:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record.model_dump(mode="json")) + "\n")
        self._records.append(record)
        return record

    def record_alert(
        self,
        *,
        alert_type: Literal["GATEWAY_BYPASS_ATTEMPT", "TOOL_MANIFEST_CHANGED"],
        severity: Literal["HIGH", "CRITICAL"],
        actor_id: str,
        detail: str,
        remediation: str,
    ) -> SecurityAlert:
        """Record a security alert for bypass attempts or manifest tampering."""
        alert = SecurityAlert(
            alert_id=f"alrt_{uuid.uuid4().hex[:12]}",
            timestamp=datetime.now(timezone.utc),
            alert_type=alert_type,
            severity=severity,
            actor_id=actor_id,
            detail=detail,
            remediation=remediation,
        )
        self._alerts.append(alert)
        return alert

    def get_timeline(self, correlation_id: str | None = None) -> list[AuditRecord]:
        """Return audit records in chronological order, optionally filtered by correlation_id."""
        if correlation_id is None:
            return list(self._records)
        return [r for r in self._records if r.correlation_id == correlation_id]

    def get_alerts(self) -> list[SecurityAlert]:
        """Return recorded security alerts."""
        return list(self._alerts)
