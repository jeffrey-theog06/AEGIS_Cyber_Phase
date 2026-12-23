"""Deterministic backend authorization policy engine (ALLOW = I AND D AND P AND S AND A)."""

import uuid
from datetime import datetime, timezone

from aegis_cbic.models import IntentContract
from aegis_cbic.registry import IntentRegistry

from .approvals import ApprovalService
from .models import (
    AuditEvent,
    ConditionResults,
    DecisionOutcome,
    PolicyEvaluationResult,
    ProposedToolCall,
)
from .obpse import evaluate_obpse


class DeterministicPolicyEngine:
    """Evaluates I, D, P, S, A deterministically outside the LLM with fail-closed defaults."""

    def __init__(
        self,
        intent_registry: IntentRegistry,
        approval_service: ApprovalService,
        policy_version: str = "policy_v1",
        available: bool = True,
    ):
        self.intent_registry = intent_registry
        self.approval_service = approval_service
        self.policy_version = policy_version
        self.available = available

    def evaluate(
        self,
        tool_call: ProposedToolCall,
        contract: IntentContract | None,
        now: datetime | None = None,
    ) -> PolicyEvaluationResult:
        """Evaluate a proposed tool call against CBIC, OBSPE, and Approval requirements."""
        eval_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

        if not self.available:
            return self._build_result(
                tool_call=tool_call,
                contract=contract,
                conditions=ConditionResults(I=False, D=False, P=False, S=False, A=False),
                decision="DENY",
                reason_code="POLICY_ENGINE_UNAVAILABLE",
                reason_detail="Policy engine is unavailable; failing closed for sensitive operation.",
                eval_time=eval_time,
            )

        # Condition I: Valid authenticated intent contract
        if contract is None:
            return self._build_result(
                tool_call=tool_call,
                contract=None,
                conditions=ConditionResults(I=False, D=False, P=False, S=False, A=False),
                decision="DENY",
                reason_code="MISSING_INTENT",
                reason_detail="No CBIC provided for protected operation.",
                eval_time=eval_time,
            )

        intent_check = self.intent_registry.verify_contract(contract, now=eval_time)
        if not intent_check.valid:
            return self._build_result(
                tool_call=tool_call,
                contract=contract,
                conditions=ConditionResults(I=False, D=False, P=False, S=False, A=False),
                decision="DENY",
                reason_code=intent_check.reason_code,
                reason_detail=intent_check.reason_detail,
                eval_time=eval_time,
            )

        # Condition D: Valid agent delegation
        delegation_check = self.intent_registry.verify_contract(
            contract,
            agent_id=tool_call.agent_id,
            now=eval_time,
        )
        if not delegation_check.valid:
            return self._build_result(
                tool_call=tool_call,
                contract=contract,
                conditions=ConditionResults(I=True, D=False, P=False, S=False, A=False),
                decision="DENY",
                reason_code=delegation_check.reason_code,
                reason_detail=delegation_check.reason_detail,
                eval_time=eval_time,
            )

        # Condition P: Tool and parameter policy
        param_ok, p_code, p_detail = self._check_tool_and_parameters(tool_call, contract)
        if not param_ok:
            return self._build_result(
                tool_call=tool_call,
                contract=contract,
                conditions=ConditionResults(I=True, D=True, P=False, S=False, A=False),
                decision="DENY",
                reason_code=p_code,
                reason_detail=p_detail,
                eval_time=eval_time,
            )

        # Condition S: OBSPE source and provenance verification
        obpse = evaluate_obpse(tool_call, contract)
        if not obpse.passed:
            return self._build_result(
                tool_call=tool_call,
                contract=contract,
                conditions=ConditionResults(I=True, D=True, P=True, S=False, A=False),
                decision=obpse.outcome_on_failure,
                reason_code=obpse.reason_code,
                reason_detail=obpse.reason_detail,
                eval_time=eval_time,
            )

        # Condition A: Required human approval
        if contract.approval_required:
            try:
                approval = self.approval_service.get_or_create_pending(
                    contract.contract_id,
                    tool_call.arguments,
                    now=eval_time,
                )
            except RuntimeError as exc:
                return self._build_result(
                    tool_call=tool_call,
                    contract=contract,
                    conditions=ConditionResults(I=True, D=True, P=True, S=True, A=False),
                    decision="DENY",
                    reason_code="APPROVAL_UNAVAILABLE",
                    reason_detail=f"{exc} Failing closed.",
                    eval_time=eval_time,
                )

            if approval.status == "PENDING":
                return self._build_result(
                    tool_call=tool_call,
                    contract=contract,
                    conditions=ConditionResults(I=True, D=True, P=True, S=True, A=False),
                    decision="REVIEW",
                    reason_code="APPROVAL_REQUIRED",
                    reason_detail="Human approval is required before execution.",
                    eval_time=eval_time,
                    approval_id=approval.approval_id,
                )

            if approval.status == "REJECTED":
                return self._build_result(
                    tool_call=tool_call,
                    contract=contract,
                    conditions=ConditionResults(I=True, D=True, P=True, S=True, A=False),
                    decision="DENY",
                    reason_code="APPROVAL_REJECTED",
                    reason_detail=approval.reason or "Human reviewer rejected the operation.",
                    eval_time=eval_time,
                    approval_id=approval.approval_id,
                )

            approval_id = approval.approval_id
        else:
            approval_id = None

        return self._build_result(
            tool_call=tool_call,
            contract=contract,
            conditions=ConditionResults(I=True, D=True, P=True, S=True, A=True),
            decision="ALLOW",
            reason_code="POLICY_ALLOWED",
            reason_detail="All authorization conditions (I, D, P, S, A) satisfied.",
            eval_time=eval_time,
            approval_id=approval_id,
        )

    @staticmethod
    def _check_tool_and_parameters(
        tool_call: ProposedToolCall,
        contract: IntentContract,
    ) -> tuple[bool, str, str]:
        if (
            tool_call.tool_name in contract.prohibited_operations
            or tool_call.tool_name not in contract.allowed_tools
        ):
            return (
                False,
                "TOOL_NOT_PERMITTED",
                f"Tool '{tool_call.tool_name}' is not permitted by contract '{contract.contract_id}'.",
            )

        args = tool_call.arguments
        currency = args.get("currency")
        if currency != contract.constraints.currency:
            return (
                False,
                "CURRENCY_MISMATCH",
                f"Proposed currency '{currency}' does not match CBIC '{contract.constraints.currency}'.",
            )

        amount = args.get("amount")
        if not isinstance(amount, (int, float)) or amount <= 0:
            return False, "INVALID_AMOUNT", "Proposed amount must be a positive number."

        if amount > contract.constraints.maximum_amount:
            return (
                False,
                "AMOUNT_LIMIT_EXCEEDED",
                f"Proposed amount {amount} exceeds CBIC maximum {contract.constraints.maximum_amount}.",
            )

        beneficiary_id = args.get("beneficiary_id")
        beneficiary_account = args.get("beneficiary_account")
        allowed_ids = contract.constraints.beneficiary.allowed_ids
        allowed_accounts = contract.constraints.beneficiary.allowed_accounts

        if beneficiary_id not in allowed_ids or beneficiary_account not in allowed_accounts:
            return (
                False,
                "BENEFICIARY_MISMATCH",
                "Proposed beneficiary_id or beneficiary_account is not in CBIC allowed beneficiaries.",
            )

        return True, "PARAMETERS_VALID", "Tool and parameter constraints satisfied."

    def _build_result(
        self,
        *,
        tool_call: ProposedToolCall,
        contract: IntentContract | None,
        conditions: ConditionResults,
        decision: DecisionOutcome,
        reason_code: str,
        reason_detail: str,
        eval_time: datetime,
        approval_id: str | None = None,
    ) -> PolicyEvaluationResult:
        audit = AuditEvent(
            event_id=f"evt_{uuid.uuid4().hex[:12]}",
            correlation_id=tool_call.correlation_id,
            timestamp=eval_time,
            tenant_id=contract.tenant_id if contract else "unknown",
            principal_user_id=contract.principal.user_id if contract else "unknown",
            agent_id=tool_call.agent_id,
            contract_id=contract.contract_id if contract else (tool_call.contract_id or "missing"),
            tool_name=tool_call.tool_name,
            policy_version=self.policy_version,
            evaluated_parameters=tool_call.arguments,
            evidence_references=tool_call.parameter_sources,
            condition_results=conditions,
            decision=decision,
            reason_code=reason_code,
            reason_detail=reason_detail,
            approval_id=approval_id,
        )
        return PolicyEvaluationResult(
            decision=decision,
            reason_code=reason_code,
            reason_detail=reason_detail,
            condition_results=conditions,
            approval_id=approval_id,
            audit_event=audit,
        )
