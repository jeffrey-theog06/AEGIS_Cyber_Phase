"""Pydantic v2 models for OBSPE provenance, policy evaluation, approvals, and audit events."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SourceType = Literal[
    "user_explicit",
    "verified_vendor_registry",
    "internal_erp",
    "external_invoice",
    "external_web",
    "unknown",
]

EvidenceLevel = Literal[
    "verified_origin",
    "propagated_influence",
    "inferred_influence",
    "unknown",
]

DecisionOutcome = Literal["ALLOW", "DENY", "REVIEW"]
ApprovalStatus = Literal["PENDING", "APPROVED", "REJECTED"]


class SourceReference(BaseModel):
    """Origin and provenance evidence attached to a sensitive parameter."""

    model_config = ConfigDict(extra="forbid")

    source_id: str = Field(min_length=1)
    source_type: SourceType
    evidence_level: EvidenceLevel
    raw_label: str | None = None


class ProposedToolCall(BaseModel):
    """Agent-proposed tool invocation with parameter source references."""

    model_config = ConfigDict(extra="forbid")

    correlation_id: str = Field(min_length=1)
    contract_id: str | None = None
    agent_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    parameter_sources: dict[str, SourceReference] = Field(default_factory=dict)


class ConditionResults(BaseModel):
    """Boolean results for ALLOW = I AND D AND P AND S AND A."""

    model_config = ConfigDict(extra="forbid")

    I: bool
    D: bool
    P: bool
    S: bool
    A: bool


class ApprovalRecord(BaseModel):
    """Human-approval record bound to a specific contract and exact arguments hash."""

    model_config = ConfigDict(extra="forbid")

    approval_id: str = Field(min_length=1)
    contract_id: str = Field(min_length=1)
    arguments_hash: str = Field(min_length=64, max_length=64)
    status: ApprovalStatus
    reviewer_id: str | None = None
    reason: str | None = None
    updated_at: datetime


class AuditEvent(BaseModel):
    """Immutable audit record emitted for every policy evaluation."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=1)
    correlation_id: str = Field(min_length=1)
    timestamp: datetime
    tenant_id: str = Field(min_length=1)
    principal_user_id: str
    agent_id: str = Field(min_length=1)
    contract_id: str
    tool_name: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    evaluated_parameters: dict[str, Any]
    evidence_references: dict[str, SourceReference]
    condition_results: ConditionResults
    decision: DecisionOutcome
    reason_code: str = Field(min_length=1)
    reason_detail: str = Field(min_length=1)
    approval_id: str | None = None


class PolicyEvaluationResult(BaseModel):
    """Combined authorization decision and audit event."""

    model_config = ConfigDict(extra="forbid")

    decision: DecisionOutcome
    reason_code: str
    reason_detail: str
    condition_results: ConditionResults
    approval_id: str | None = None
    audit_event: AuditEvent
