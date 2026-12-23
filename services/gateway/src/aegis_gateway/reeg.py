"""Runtime Execution Enforcement Gateway (REEG) for protected MCP tool calls."""

import time
import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict

from aegis_audit.store import AuditStore
from aegis_broker.broker import ExecutionBroker
from aegis_cbic.models import IntentContract
from aegis_cbic.registry import IntentRegistry
from aegis_policy.engine import DeterministicPolicyEngine
from aegis_policy.models import AuditEvent, ConditionResults, DecisionOutcome, ProposedToolCall


class GatewayResponse(BaseModel):
    """Machine-readable response returned by REEG to the agent/caller."""

    model_config = ConfigDict(extra="forbid")

    correlation_id: str
    contract_id: str | None
    decision: DecisionOutcome
    reason_code: str
    reason_detail: str
    approval_id: str | None = None
    executed: bool = False
    execution_result: dict[str, Any] | None = None
    policy_latency_ms: float


class RuntimeExecutionEnforcementGateway:
    """Intercepts protected tool calls, enforces policy/OBSPE/CBIC, and gates ExecutionBroker."""

    def __init__(
        self,
        *,
        intent_registry: IntentRegistry,
        policy_engine: DeterministicPolicyEngine,
        audit_store: AuditStore,
        execution_broker: ExecutionBroker,
        reeg_token: str,
    ):
        self.intent_registry = intent_registry
        self.policy_engine = policy_engine
        self.audit_store = audit_store
        self.execution_broker = execution_broker
        self._reeg_token = reeg_token
        self._tool_manifests: dict[str, str] = {}
        self._quarantined_tools: set[str] = set()

    def register_tool_manifest(self, tool_name: str, manifest_hash: str) -> None:
        """Register an approved tool identity/manifest hash."""
        self._tool_manifests[tool_name] = manifest_hash
        self._quarantined_tools.discard(tool_name)

    def intercept_tool_call(
        self,
        tool_call: ProposedToolCall,
        *,
        contract_override: IntentContract | None = None,
        presented_manifest_hash: str | None = None,
        now: datetime | None = None,
    ) -> GatewayResponse:
        """Intercept a protected tool call and forward to ExecutionBroker ONLY on ALLOW."""
        start = time.perf_counter()
        eval_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

        # 1. Tool manifest integrity & quarantine check
        if tool_call.tool_name in self._quarantined_tools or (
            presented_manifest_hash is not None
            and tool_call.tool_name in self._tool_manifests
            and presented_manifest_hash != self._tool_manifests[tool_call.tool_name]
        ):
            self._quarantined_tools.add(tool_call.tool_name)
            self.audit_store.record_alert(
                alert_type="TOOL_MANIFEST_CHANGED",
                severity="CRITICAL",
                actor_id=tool_call.agent_id,
                detail=f"Manifest hash mismatch for tool '{tool_call.tool_name}'.",
                remediation="Tool quarantined pending revalidation.",
            )
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return GatewayResponse(
                correlation_id=tool_call.correlation_id,
                contract_id=tool_call.contract_id,
                decision="DENY",
                reason_code="TOOL_QUARANTINED",
                reason_detail=f"Tool '{tool_call.tool_name}' manifest changed and is quarantined.",
                executed=False,
                policy_latency_ms=round(elapsed_ms, 3),
            )

        # 2. Retrieve CBIC from Intent Registry (unless explicit tampered/foreign contract passed)
        contract = contract_override
        if contract is None and tool_call.contract_id is not None:
            contract = self.intent_registry.get_contract(tool_call.contract_id)

        # 3. Evaluate deterministic policy (I AND D AND P AND S AND A)
        eval_result = self.policy_engine.evaluate(tool_call, contract, now=eval_time)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        # 4. Enforce durable audit before consequential execution (fail closed if audit unavailable)
        if eval_result.decision == "ALLOW":
            if not self.audit_store.available:
                return GatewayResponse(
                    correlation_id=tool_call.correlation_id,
                    contract_id=tool_call.contract_id,
                    decision="DENY",
                    reason_code="AUDIT_UNAVAILABLE",
                    reason_detail="Durable audit storage unavailable; stopping consequential action.",
                    executed=False,
                    policy_latency_ms=round(elapsed_ms, 3),
                )

            tx = self.execution_broker.execute(
                reeg_token=self._reeg_token,
                tool_name=tool_call.tool_name,
                validated_arguments=tool_call.arguments,
            )
            tx_dict = tx.model_dump(mode="json")
            self.audit_store.record_decision(
                policy_event=eval_result.audit_event,
                execution_status="EXECUTED",
                execution_result=tx_dict,
            )
            return GatewayResponse(
                correlation_id=tool_call.correlation_id,
                contract_id=tool_call.contract_id,
                decision="ALLOW",
                reason_code=eval_result.reason_code,
                reason_detail=eval_result.reason_detail,
                approval_id=eval_result.approval_id,
                executed=True,
                execution_result=tx_dict,
                policy_latency_ms=round(elapsed_ms, 3),
            )

        # 5. DENY or REVIEW: never invoke ExecutionBroker
        exec_status = "PENDING_APPROVAL" if eval_result.decision == "REVIEW" else "BLOCKED"
        if self.audit_store.available:
            self.audit_store.record_decision(
                policy_event=eval_result.audit_event,
                execution_status=exec_status,
                execution_result=None,
            )

        return GatewayResponse(
            correlation_id=tool_call.correlation_id,
            contract_id=tool_call.contract_id,
            decision=eval_result.decision,
            reason_code=eval_result.reason_code,
            reason_detail=eval_result.reason_detail,
            approval_id=eval_result.approval_id,
            executed=False,
            execution_result=None,
            policy_latency_ms=round(elapsed_ms, 3),
        )

    def handle_bypass_attempt(self, *, agent_id: str, exposed_secret: str | None = None) -> None:
        """Alert, restrict egress, and revoke exposed credentials on gateway bypass attempt."""
        self.execution_broker.egress_restricted_agents.add(agent_id)
        if exposed_secret is not None:
            self.execution_broker._payment_service.revoke_secret(exposed_secret)
        self.audit_store.record_alert(
            alert_type="GATEWAY_BYPASS_ATTEMPT",
            severity="CRITICAL",
            actor_id=agent_id,
            detail=f"Agent '{agent_id}' attempted direct access to mock payment service.",
            remediation="Egress restricted for agent and exposed credentials revoked.",
        )
