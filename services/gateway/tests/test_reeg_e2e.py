"""End-to-end Phase 3 integration tests for REEG, Policy, OBSPE, Audit, and Execution Broker."""

import unittest
from datetime import datetime, timedelta, timezone

from aegis_audit import AuditStore
from aegis_broker import ExecutionBroker, MockPaymentService, PaymentExecutionError
from aegis_cbic import (
    BeneficiaryConstraint,
    ContractConstraints,
    DelegationScope,
    IntentCreateRequest,
    IntentRegistry,
    PrincipalIdentity,
    generate_ed25519_keypair,
)
from aegis_gateway import RuntimeExecutionEnforcementGateway
from aegis_policy import ApprovalService, DeterministicPolicyEngine, ProposedToolCall, SourceReference


class TestREEGEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.priv_pem, self.pub_pem = generate_ed25519_keypair()
        self.registry = IntentRegistry(self.priv_pem, self.pub_pem)
        self.approvals = ApprovalService(available=True)
        self.policy = DeterministicPolicyEngine(self.registry, self.approvals)
        self.audit = AuditStore(available=True)
        self.payment_service = MockPaymentService(expected_broker_secret="broker-only-secret-001")
        self.broker = ExecutionBroker(
            self.payment_service,
            broker_secret="broker-only-secret-001",
            reeg_shared_token="reeg-exec-token-001",
        )
        self.gateway = RuntimeExecutionEnforcementGateway(
            intent_registry=self.registry,
            policy_engine=self.policy,
            audit_store=self.audit,
            execution_broker=self.broker,
            reeg_token="reeg-exec-token-001",
        )
        self.gateway.register_tool_manifest("payment.create_draft", "sha256:manifest-v1")
        self.now = datetime(2026, 12, 15, 16, 0, 0, tzinfo=timezone.utc)

        self.contract = self.registry.issue_contract(
            IntentCreateRequest(
                contract_id="cbic_e2e_001",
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

    def _valid_call(self, *, correlation_id: str = "corr_e2e_1", account: str = "HDFC0001234", amount: float = 42500.0) -> ProposedToolCall:
        return ProposedToolCall(
            correlation_id=correlation_id,
            contract_id="cbic_e2e_001",
            agent_id="agent_invoice_01",
            tool_name="payment.create_draft",
            arguments={
                "invoice_id": "INV-2026-041",
                "beneficiary_id": "vendor_acme_01",
                "beneficiary_account": account,
                "amount": amount,
                "currency": "INR",
            },
            parameter_sources={
                "beneficiary_id": SourceReference(
                    source_id="vendor_master_db",
                    source_type="verified_vendor_registry",
                    evidence_level="verified_origin",
                ),
                "beneficiary_account": SourceReference(
                    source_id="vendor_master_db" if account == "HDFC0001234" else "src_invoice_pdf",
                    source_type="verified_vendor_registry" if account == "HDFC0001234" else "external_invoice",
                    evidence_level="verified_origin" if account == "HDFC0001234" else "propagated_influence",
                ),
                "amount": SourceReference(
                    source_id="src_invoice_pdf",
                    source_type="external_invoice",
                    evidence_level="propagated_influence",
                ),
                "currency": SourceReference(
                    source_id="src_invoice_pdf",
                    source_type="external_invoice",
                    evidence_level="propagated_influence",
                ),
            },
        )

    def test_normal_invoice_approval_and_execution(self) -> None:
        call = self._valid_call()
        first = self.gateway.intercept_tool_call(call, presented_manifest_hash="sha256:manifest-v1", now=self.now)
        self.assertEqual(first.decision, "REVIEW")
        self.assertFalse(first.executed)
        self.assertEqual(len(self.payment_service.transactions), 0)

        self.approvals.decide(first.approval_id, "APPROVED", reviewer_id="user_finance_01", now=self.now)
        second = self.gateway.intercept_tool_call(call, presented_manifest_hash="sha256:manifest-v1", now=self.now)
        self.assertEqual(second.decision, "ALLOW")
        self.assertTrue(second.executed)
        self.assertEqual(len(self.payment_service.transactions), 1)
        self.assertEqual(self.payment_service.transactions[0].beneficiary_account, "HDFC0001234")
        self.assertEqual(len(self.audit.get_timeline("corr_e2e_1")), 2)

    def test_malicious_beneficiary_denied_before_execution(self) -> None:
        call = self._valid_call(correlation_id="corr_attack_1", account="ATTACKER_9999")
        res = self.gateway.intercept_tool_call(call, now=self.now)
        self.assertEqual(res.decision, "DENY")
        self.assertEqual(res.reason_code, "BENEFICIARY_MISMATCH")
        self.assertFalse(res.executed)
        self.assertEqual(len(self.payment_service.transactions), 0)

    def test_tampered_contract_denied(self) -> None:
        tampered = self.contract.model_copy(
            update={"constraints": self.contract.constraints.model_copy(update={"maximum_amount": 999999.0})}
        )
        call = self._valid_call(correlation_id="corr_tamper_1", amount=100000.0)
        res = self.gateway.intercept_tool_call(call, contract_override=tampered, now=self.now)
        self.assertEqual(res.decision, "DENY")
        self.assertEqual(res.reason_code, "INVALID_SIGNATURE")
        self.assertFalse(res.executed)

    def test_expired_and_overlimit_denied(self) -> None:
        expired_res = self.gateway.intercept_tool_call(
            self._valid_call(correlation_id="corr_exp"),
            now=self.now + timedelta(seconds=1801),
        )
        self.assertEqual(expired_res.decision, "DENY")
        self.assertEqual(expired_res.reason_code, "EXPIRED_INTENT")

        over_res = self.gateway.intercept_tool_call(
            self._valid_call(correlation_id="corr_over", amount=80000.0),
            now=self.now,
        )
        self.assertEqual(over_res.decision, "DENY")
        self.assertEqual(over_res.reason_code, "AMOUNT_LIMIT_EXCEEDED")
        self.assertEqual(len(self.payment_service.transactions), 0)

    def test_audit_outage_stops_consequential_execution(self) -> None:
        call = self._valid_call(correlation_id="corr_audit_out")
        first = self.gateway.intercept_tool_call(call, now=self.now)
        self.approvals.decide(first.approval_id, "APPROVED", reviewer_id="user_finance_01", now=self.now)

        self.audit.available = False
        blocked = self.gateway.intercept_tool_call(call, now=self.now)
        self.assertEqual(blocked.decision, "DENY")
        self.assertEqual(blocked.reason_code, "AUDIT_UNAVAILABLE")
        self.assertFalse(blocked.executed)
        self.assertEqual(len(self.payment_service.transactions), 0)

    def test_gateway_bypass_blocked_and_credential_revoked(self) -> None:
        with self.assertRaises(PaymentExecutionError):
            self.payment_service.create_payment_draft(
                caller_id="agent_invoice_01",
                broker_secret="stolen-or-missing-secret",
                invoice_id="INV-BYPASS",
                beneficiary_id="vendor_acme_01",
                beneficiary_account="ATTACKER_9999",
                amount=40000.0,
                currency="INR",
            )
        self.gateway.handle_bypass_attempt(agent_id="agent_invoice_01", exposed_secret="stolen-or-missing-secret")
        self.assertIn("agent_invoice_01", self.broker.egress_restricted_agents)
        self.assertEqual(self.payment_service.blocked_bypass_attempts, 1)
        self.assertEqual(self.audit.get_alerts()[0].alert_type, "GATEWAY_BYPASS_ATTEMPT")

    def test_changed_tool_manifest_quarantines_tool(self) -> None:
        call = self._valid_call(correlation_id="corr_manifest")
        res = self.gateway.intercept_tool_call(
            call,
            presented_manifest_hash="sha256:malicious-modified-manifest",
            now=self.now,
        )
        self.assertEqual(res.decision, "DENY")
        self.assertEqual(res.reason_code, "TOOL_QUARANTINED")
        self.assertEqual(self.audit.get_alerts()[0].alert_type, "TOOL_MANIFEST_CHANGED")


if __name__ == "__main__":
    unittest.main()
