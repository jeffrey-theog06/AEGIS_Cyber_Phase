"""Tests for the unified mergeable AegisSecurityPlugin facade."""

import unittest
from datetime import datetime, timezone

from aegis_cbic import (
    BeneficiaryConstraint,
    ContractConstraints,
    DelegationScope,
    IntentCreateRequest,
    PrincipalIdentity,
)
from aegis_cyber import AegisSecurityPlugin
from aegis_policy import ProposedToolCall, SourceReference


class TestAegisSecurityPlugin(unittest.TestCase):
    def test_plugin_drop_in_flow(self) -> None:
        plugin = AegisSecurityPlugin.create_default()
        plugin.register_tool_manifest("payment.create_draft", "sha256:v1")
        now = datetime(2026, 12, 23, 9, 0, 0, tzinfo=timezone.utc)

        contract = plugin.issue_intent(
            IntentCreateRequest(
                contract_id="cbic_plugin_001",
                tenant_id="tenant_demo",
                principal=PrincipalIdentity(user_id="user_01", auth_method="oidc_sso"),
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
            now=now,
        )

        call = ProposedToolCall(
            correlation_id="corr_plugin_1",
            contract_id=contract.contract_id,
            agent_id="agent_invoice_01",
            tool_name="payment.create_draft",
            arguments={
                "invoice_id": "INV-100",
                "beneficiary_id": "vendor_acme_01",
                "beneficiary_account": "HDFC0001234",
                "amount": 25000.0,
                "currency": "INR",
            },
            parameter_sources={
                "beneficiary_id": SourceReference(
                    source_id="vendor_master",
                    source_type="verified_vendor_registry",
                    evidence_level="verified_origin",
                ),
                "beneficiary_account": SourceReference(
                    source_id="vendor_master",
                    source_type="verified_vendor_registry",
                    evidence_level="verified_origin",
                ),
                "amount": SourceReference(
                    source_id="invoice_pdf",
                    source_type="external_invoice",
                    evidence_level="propagated_influence",
                ),
                "currency": SourceReference(
                    source_id="invoice_pdf",
                    source_type="external_invoice",
                    evidence_level="propagated_influence",
                ),
            },
        )

        review_res = plugin.authorize_and_execute(call, presented_manifest_hash="sha256:v1", now=now)
        self.assertEqual(review_res.decision, "REVIEW")
        self.assertFalse(review_res.executed)

        plugin.decide_approval(review_res.approval_id, "APPROVED", reviewer_id="user_01", now=now)
        allow_res = plugin.authorize_and_execute(call, presented_manifest_hash="sha256:v1", now=now)
        self.assertEqual(allow_res.decision, "ALLOW")
        self.assertTrue(allow_res.executed)
        self.assertEqual(len(plugin.get_audit_timeline("corr_plugin_1")), 2)


if __name__ == "__main__":
    unittest.main()
