"""Unit tests for AEGIS Phase 1 CBIC signing, registration, and verification."""

import unittest
from datetime import datetime, timedelta, timezone

from aegis_cbic import (
    BeneficiaryConstraint,
    ContractConstraints,
    DelegationScope,
    IntentCreateRequest,
    IntentRegistry,
    PrincipalIdentity,
    generate_ed25519_keypair,
)


class TestCBICRegistry(unittest.TestCase):
    def setUp(self) -> None:
        self.priv_pem, self.pub_pem = generate_ed25519_keypair()
        self.registry = IntentRegistry(self.priv_pem, self.pub_pem)
        self.now = datetime(2026, 12, 15, 15, 0, 0, tzinfo=timezone.utc)
        self.request = IntentCreateRequest(
            contract_id="cbic_test_001",
            tenant_id="tenant_demo",
            principal=PrincipalIdentity(user_id="user_01", auth_method="oidc_sso", role="ap_manager"),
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
            ttl_seconds=600,
        )

    def test_valid_contract_passes_verification(self) -> None:
        contract = self.registry.issue_contract(self.request, now=self.now)
        res = self.registry.verify_contract(
            contract,
            agent_id="agent_invoice_01",
            tool_name="payment.create_draft",
            now=self.now + timedelta(seconds=60),
        )
        self.assertTrue(res.valid)
        self.assertEqual(res.reason_code, "INTENT_VALID")

    def test_tampered_amount_is_rejected(self) -> None:
        contract = self.registry.issue_contract(self.request, now=self.now)
        tampered = contract.model_copy(
            update={
                "constraints": contract.constraints.model_copy(update={"maximum_amount": 999999.0})
            }
        )
        res = self.registry.verify_contract(tampered, now=self.now)
        self.assertFalse(res.valid)
        self.assertEqual(res.reason_code, "INVALID_SIGNATURE")

    def test_tampered_beneficiary_is_rejected(self) -> None:
        contract = self.registry.issue_contract(self.request, now=self.now)
        tampered_beneficiary = contract.constraints.beneficiary.model_copy(
            update={"allowed_accounts": ["ATTACKER9999"]}
        )
        tampered = contract.model_copy(
            update={
                "constraints": contract.constraints.model_copy(update={"beneficiary": tampered_beneficiary})
            }
        )
        res = self.registry.verify_contract(tampered, now=self.now)
        self.assertFalse(res.valid)
        self.assertEqual(res.reason_code, "INVALID_SIGNATURE")

    def test_expired_contract_is_rejected(self) -> None:
        contract = self.registry.issue_contract(self.request, now=self.now)
        res = self.registry.verify_contract(
            contract,
            now=self.now + timedelta(seconds=601),
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.reason_code, "EXPIRED_INTENT")

    def test_delegation_mismatch_is_rejected(self) -> None:
        contract = self.registry.issue_contract(self.request, now=self.now)
        res = self.registry.verify_contract(
            contract,
            agent_id="rogue_agent_99",
            now=self.now,
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.reason_code, "DELEGATION_MISMATCH")

    def test_prohibited_or_unlisted_tool_is_rejected(self) -> None:
        contract = self.registry.issue_contract(self.request, now=self.now)
        res = self.registry.verify_contract(
            contract,
            agent_id="agent_invoice_01",
            tool_name="vendor.modify_bank_details",
            now=self.now,
        )
        self.assertFalse(res.valid)
        self.assertEqual(res.reason_code, "TOOL_NOT_PERMITTED")

    def test_replay_nonce_is_rejected(self) -> None:
        contract = self.registry.issue_contract(self.request, now=self.now)
        first = self.registry.verify_contract(contract, now=self.now, consume_nonce=True)
        self.assertTrue(first.valid)
        second = self.registry.verify_contract(contract, now=self.now, consume_nonce=True)
        self.assertFalse(second.valid)
        self.assertEqual(second.reason_code, "REPLAYED_INTENT")

    def test_unregistered_contract_with_foreign_key_is_rejected(self) -> None:
        other_priv, other_pub = generate_ed25519_keypair()
        other_registry = IntentRegistry(other_priv, other_pub)
        foreign_contract = other_registry.issue_contract(self.request, now=self.now)
        res = self.registry.verify_contract(foreign_contract, now=self.now)
        self.assertFalse(res.valid)
        self.assertEqual(res.reason_code, "INVALID_SIGNATURE")


if __name__ == "__main__":
    unittest.main()
