"""Human-approval service bound to exact contract ID and canonical arguments hash."""

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from .models import ApprovalRecord, ApprovalStatus


def compute_arguments_hash(arguments: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hash of proposed tool-call arguments."""
    canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ApprovalService:
    """Manages action-specific human approvals and supports fail-closed outage simulation."""

    def __init__(self, available: bool = True):
        self.available = available
        self._records_by_key: dict[tuple[str, str], ApprovalRecord] = {}
        self._records_by_id: dict[str, ApprovalRecord] = {}

    def get_or_create_pending(
        self,
        contract_id: str,
        arguments: dict[str, Any],
        now: datetime | None = None,
    ) -> ApprovalRecord:
        """Return an existing approval record for (contract_id, arguments_hash) or create PENDING."""
        if not self.available:
            raise RuntimeError("Approval service is unavailable.")

        args_hash = compute_arguments_hash(arguments)
        key = (contract_id, args_hash)
        if key in self._records_by_key:
            return self._records_by_key[key]

        record = ApprovalRecord(
            approval_id=f"appr_{uuid.uuid4().hex[:12]}",
            contract_id=contract_id,
            arguments_hash=args_hash,
            status="PENDING",
            updated_at=(now or datetime.now(timezone.utc)).astimezone(timezone.utc),
        )
        self._records_by_key[key] = record
        self._records_by_id[record.approval_id] = record
        return record

    def decide(
        self,
        approval_id: str,
        status: ApprovalStatus,
        reviewer_id: str,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        """Record an explicit human APPROVED or REJECTED decision."""
        if not self.available:
            raise RuntimeError("Approval service is unavailable.")
        if status == "PENDING":
            raise ValueError("Decision must be APPROVED or REJECTED.")

        existing = self._records_by_id.get(approval_id)
        if existing is None:
            raise KeyError(f"Approval '{approval_id}' not found.")

        updated = existing.model_copy(
            update={
                "status": status,
                "reviewer_id": reviewer_id,
                "reason": reason,
                "updated_at": (now or datetime.now(timezone.utc)).astimezone(timezone.utc),
            }
        )
        self._records_by_id[approval_id] = updated
        self._records_by_key[(updated.contract_id, updated.arguments_hash)] = updated
        return updated
