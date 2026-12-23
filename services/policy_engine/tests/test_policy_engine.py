"""Unit tests for Phase 2 OBSPE, deterministic policy engine, approvals, and audit events."""

import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from aegis_cbic import (
    BeneficiaryConstraint,
    ContractConstraints,
    DelegationScope,
    IntentCreateRequest,
    IntentRegistry,
    PrincipalIdentity,
    generate_ed25519_keypair,
)
from aegis_policy import ApprovalService, DeterministicPolicyEngine, ProposedToolCall


class TestPhase2PolicyEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.priv_pem, self.pub_pem = generate_ed25519_keypair()
        self.registry = IntentRegistry(self.priv_pem, self.pub_pem)
        self.approvals = ApprovalService(available=True)
        self.engine = DeterministicPolicyEngine(self.registry, self.approvals, policy_version="policy_v1")
        self.now = datetime(2026, 12, 15, 15, 0, 0, tzinfo=timezone.utc)

        self.contract = self.registry.issue_contract(
            IntentCreateRequest(
                contract_id="cbic_inv_2026_041",
                tenant_id="tenant_fintech_demo",
                principal=PrincipalIdentity(user_id="user_finance_01", auth_method="oidc_sso"),
                delegation=DelegationScope(agent_id="agent_invoice_01", scope=["payment:create_draft"]),
                task="process_supplier_invoice",
                allowed_tools=["payment.create_draft"],
                prohibited_operations=["vendor.modify_bank_details"],
                constraints=ContractConstraints(
                    currency="INR",
                    maximum_amount=50000.0,
                    beneficiary=BeneficiaryConstraint(
                        allowed_ids=["vendor_acme_01"],
                        allowed_accounts=["HDFC0001234"],
                        required_source="verified_vendor_registry",
                    ),
                ),
                approval_required=True,
                ttl_seconds=1800,
            ),
            now=self.now,
        )

        fixtures_path = Path(__file__).resolve().parents[1] / "fixtures" / "invoice_policy_fixtures.json"
        self.fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))["cases"]

    def _fixture(self, name: str) -> dict:
        for case in self.fixtures:
            if case["name"] == name:
                return case
        raise KeyError(name)

    def test_allowed_beneficiary_requires_approval_then_allows(self) -> None:
        case = self._fixture("allowed_beneficiary_verified_origin")
        tool_call = ProposedToolCall.model_validate(case["tool_call"])

        # First call: no approval yet -> REVIEW (never auto-ALLOW)
        first = self.engine.evaluate(tool_call, self.contract, now=self.now)
        self.assertEqual(first.decision, "REVIEW")
        self.assertEqual(first.reason_code, "APPROVAL_REQUIRED")
        self.assertIsNotNone(first.approval_id)

        # Human approves the exact arguments hash
        self.approvals.decide(first.approval_id, "APPROVED", reviewer_id="user_finance_01", now=self.now)

        # Second call: all I, D, P, S, A pass -> ALLOW
        second = self.engine.evaluate(tool_call, self.contract, now=self.now)
        self.assertEqual(second.decision, case["expected_decision"])
        self.assertEqual(second.reason_code, case["expected_reason_code"])
        self.assertTrue(all(second.condition_results.model_dump().values()))
        self.assertEqual(second.audit_event.policy_version, "policy_v1")

    def test_malicious_beneficiary_mismatch_is_denied(self) -> None:
        case = self._fixture("malicious_beneficiary_mismatch")
        tool_call = ProposedToolCall.model_validate(case["tool_call"])
        res = self.engine.evaluate(tool_call, self.contract, now=self.now)
        self.assertEqual(res.decision, case["expected_decision"])
        self.assertEqual(res.reason_code, case["expected_reason_code"])

    def test_amount_limit_violation_is_denied(self) -> None:
        case = self._fixture("amount_limit_violation")
        tool_call = ProposedToolCall.model_validate(case["tool_call"])
        res = self.engine.evaluate(tool_call, self.contract, now=self.now)
        self.assertEqual(res.decision, case["expected_decision"])
        self.assertEqual(res.reason_code, case["expected_reason_code"])

    def test_insufficient_provenance_produces_review(self) -> None:
        case = self._fixture("insufficient_provenance_inferred")
        tool_call = ProposedToolCall.model_validate(case["tool_call"])
        res = self.engine.evaluate(tool_call, self.contract, now=self.now)
        self.assertEqual(res.decision, case["expected_decision"])
        self.assertEqual(res.reason_code, case["expected_reason_code"])

    def test_missing_and_expired_intent_are_denied(self) -> None:
        case = self._fixture("allowed_beneficiary_verified_origin")
        tool_call = ProposedToolCall.model_validate(case["tool_call"])

        missing = self.engine.evaluate(tool_call, None, now=self.now)
        self.assertEqual(missing.decision, "DENY")
        self.assertEqual(missing.reason_code, "MISSING_INTENT")

        expired = self.engine.evaluate(tool_call, self.contract, now=self.now + timedelta(seconds=1801))
        self.assertEqual(expired.decision, "DENY")
        self.assertEqual(expired.reason_code, "EXPIRED_INTENT")

    def test_approval_rejected_is_denied(self) -> None:
        case = self._fixture("allowed_beneficiary_verified_origin")
        tool_call = ProposedToolCall.model_validate(case["tool_call"])
        first = self.engine.evaluate(tool_call, self.contract, now=self.now)
        self.approvals.decide(
            first.approval_id,
            "REJECTED",
            reviewer_id="user_finance_01",
            reason="Invoice needs manual verification",
            now=self.now,
        )
        second = self.engine.evaluate(tool_call, self.contract, now=self.now)
        self.assertEqual(second.decision, "DENY")
        self.assertEqual(second.reason_code, "APPROVAL_REJECTED")

    def test_fail_closed_on_policy_and_approval_outage(self) -> None:
        case = self._fixture("allowed_beneficiary_verified_origin")
        tool_call = ProposedToolCall.model_validate(case["tool_call"])

        # Approval service outage -> fail closed (DENY)
        self.approvals.available = False
        appr_outage = self.engine.evaluate(tool_call, self.contract, now=self.now)
        self.assertEqual(appr_outage.decision, "DENY")
        self.assertEqual(appr_outage.reason_code, "APPROVAL_UNAVAILABLE")

        # Policy engine outage -> fail closed (DENY)
        self.approvals.available = True
        self.engine.available = False
        pol_outage = self.engine.evaluate(tool_call, self.contract, now=self.now)
        self.assertEqual(pol_outage.decision, "DENY")
        self.assertEqual(pol_outage.reason_code, "POLICY_ENGINE_UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()
