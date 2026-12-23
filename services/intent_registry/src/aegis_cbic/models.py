"""Pydantic v2 data models for AEGIS Context-Bound Intent Contracts (CBIC)."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class PrincipalIdentity(BaseModel):
    """Authenticated human user who authorized the task."""

    model_config = ConfigDict(extra="forbid")

    user_id: str = Field(min_length=1)
    auth_method: str = Field(min_length=1)
    role: str | None = None


class DelegationScope(BaseModel):
    """Delegated AI agent identity and allowed operational scope."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1)
    scope: list[str] = Field(min_length=1)


class BeneficiaryConstraint(BaseModel):
    """Approved beneficiary identifiers, accounts, and required origin."""

    model_config = ConfigDict(extra="forbid")

    allowed_ids: list[str] = Field(min_length=1)
    allowed_accounts: list[str] = Field(min_length=1)
    required_source: Literal["verified_vendor_registry", "user_explicit"]


class ContractConstraints(BaseModel):
    """Task-level financial and destination constraints."""

    model_config = ConfigDict(extra="forbid")

    currency: str = Field(pattern=r"^[A-Z]{3}$")
    maximum_amount: float = Field(gt=0)
    beneficiary: BeneficiaryConstraint


class ContractSignature(BaseModel):
    """Cryptographic signature metadata for a CBIC."""

    model_config = ConfigDict(extra="forbid")

    algorithm: Literal["Ed25519"] = "Ed25519"
    key_id: str = Field(min_length=1)
    value: str = Field(min_length=1)


class IntentContract(BaseModel):
    """Signed Context-Bound Intent Contract (CBIC)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    contract_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    principal: PrincipalIdentity
    delegation: DelegationScope
    task: str = Field(min_length=1)
    allowed_tools: list[str] = Field(min_length=1)
    prohibited_operations: list[str] = Field(default_factory=list)
    constraints: ContractConstraints
    approval_required: bool
    policy_version: str = Field(min_length=1)
    issued_at: datetime
    expires_at: datetime
    nonce: str = Field(min_length=16)
    signature: ContractSignature


class IntentCreateRequest(BaseModel):
    """Explicit user-intent input used to mint and sign a new CBIC."""

    model_config = ConfigDict(extra="forbid")

    contract_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    principal: PrincipalIdentity
    delegation: DelegationScope
    task: str = Field(min_length=1)
    allowed_tools: list[str] = Field(min_length=1)
    prohibited_operations: list[str] = Field(default_factory=list)
    constraints: ContractConstraints
    approval_required: bool = True
    policy_version: str = "policy_v1"
    ttl_seconds: int = Field(default=900, gt=0, le=86400)


class VerificationResult(BaseModel):
    """Result of verifying a CBIC at the AEGIS enforcement boundary."""

    model_config = ConfigDict(extra="forbid")

    valid: bool
    reason_code: str
    reason_detail: str
    contract_id: str | None = None
