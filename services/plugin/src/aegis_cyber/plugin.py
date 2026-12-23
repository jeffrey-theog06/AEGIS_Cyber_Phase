"""Drop-in plugin facade wiring CBIC, OBSPE, Policy Engine, REEG, Audit, and Execution Broker."""

import secrets
from datetime import datetime
from pathlib import Path
from typing import Callable

from aegis_audit import AuditRecord, AuditStore, SecurityAlert
from aegis_broker import ExecutionBroker, MockPaymentService
from aegis_cbic import (
    IntentContract,
    IntentCreateRequest,
    IntentRegistry,
    generate_ed25519_keypair,
)
from aegis_gateway import GatewayResponse, RuntimeExecutionEnforcementGateway
from aegis_policy import (
    ApprovalRecord,
    ApprovalService,
    ApprovalStatus,
    DeterministicPolicyEngine,
    ProposedToolCall,
)


class AegisSecurityPlugin:
    """Mergeable security plugin for protecting AI-agent tool calls at the execution boundary."""

    def __init__(
        self,
        *,
        intent_registry: IntentRegistry,
        approval_service: ApprovalService,
        policy_engine: DeterministicPolicyEngine,
        audit_store: AuditStore,
        payment_service: MockPaymentService,
        execution_broker: ExecutionBroker,
        gateway: RuntimeExecutionEnforcementGateway,
    ):
        self.intent_registry = intent_registry
        self.approval_service = approval_service
        self.policy_engine = policy_engine
        self.audit_store = audit_store
        self.payment_service = payment_service
        self.execution_broker = execution_broker
        self.gateway = gateway

    @classmethod
    def create_default(
        cls,
        *,
        audit_log_path: Path | None = None,
        policy_version: str = "policy_v1",
        key_id: str = "aegis-ed25519-plugin-1",
        payment_executor: Callable | None = None,
    ) -> "AegisSecurityPlugin":
        """Create a ready-to-use AEGIS security plugin with generated Ed25519 keys and isolated secrets."""
        del payment_executor  # Reserved for future custom broker adapters
        priv_pem, pub_pem = generate_ed25519_keypair()
        broker_secret = secrets.token_hex(24)
        reeg_token = secrets.token_hex(24)

        intent_registry = IntentRegistry(priv_pem, pub_pem, key_id=key_id)
        approval_service = ApprovalService(available=True)
        policy_engine = DeterministicPolicyEngine(
            intent_registry=intent_registry,
            approval_service=approval_service,
            policy_version=policy_version,
        )
        audit_store = AuditStore(log_path=audit_log_path, available=True)
        payment_service = MockPaymentService(expected_broker_secret=broker_secret)
        execution_broker = ExecutionBroker(
            payment_service=payment_service,
            broker_secret=broker_secret,
            reeg_shared_token=reeg_token,
        )
        gateway = RuntimeExecutionEnforcementGateway(
            intent_registry=intent_registry,
            policy_engine=policy_engine,
            audit_store=audit_store,
            execution_broker=execution_broker,
            reeg_token=reeg_token,
        )
        return cls(
            intent_registry=intent_registry,
            approval_service=approval_service,
            policy_engine=policy_engine,
            audit_store=audit_store,
            payment_service=payment_service,
            execution_broker=execution_broker,
            gateway=gateway,
        )

    def register_tool_manifest(self, tool_name: str, manifest_hash: str) -> None:
        """Register an approved tool manifest hash for runtime integrity verification."""
        self.gateway.register_tool_manifest(tool_name, manifest_hash)

    def issue_intent(self, request: IntentCreateRequest, now: datetime | None = None) -> IntentContract:
        """Convert explicit authenticated user intent into a signed CBIC."""
        return self.intent_registry.issue_contract(request, now=now)

    def authorize_and_execute(
        self,
        tool_call: ProposedToolCall,
        *,
        presented_manifest_hash: str | None = None,
        now: datetime | None = None,
    ) -> GatewayResponse:
        """Intercept a proposed tool call through REEG; execute ONLY on ALLOW."""
        return self.gateway.intercept_tool_call(
            tool_call,
            presented_manifest_hash=presented_manifest_hash,
            now=now,
        )

    def decide_approval(
        self,
        approval_id: str,
        status: ApprovalStatus,
        reviewer_id: str,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        """Record a human APPROVED or REJECTED decision for a pending REVIEW action."""
        return self.approval_service.decide(
            approval_id=approval_id,
            status=status,
            reviewer_id=reviewer_id,
            reason=reason,
            now=now,
        )

    def get_audit_timeline(self, correlation_id: str | None = None) -> list[AuditRecord]:
        """Return durable audit records for backend/UI inspection."""
        return self.audit_store.get_timeline(correlation_id=correlation_id)

    def get_alerts(self) -> list[SecurityAlert]:
        """Return security alerts (bypass attempts, tool manifest tampering)."""
        return self.audit_store.get_alerts()
