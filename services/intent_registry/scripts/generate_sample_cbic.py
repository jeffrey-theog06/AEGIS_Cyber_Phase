"""Generate and verify the Phase 1 signed sample CBIC contract."""

import json
from datetime import datetime, timezone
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


def main() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    sample_path = repo_root / "schemas" / "samples" / "cbic-sample-invoice-payment.json"
    sample_path.parent.mkdir(parents=True, exist_ok=True)

    priv_pem, pub_pem = generate_ed25519_keypair()
    registry = IntentRegistry(priv_pem, pub_pem, key_id="aegis-ed25519-phase1-sample")

    request = IntentCreateRequest(
        contract_id="cbic_inv_2026_041",
        tenant_id="tenant_fintech_demo",
        principal=PrincipalIdentity(
            user_id="user_finance_01",
            auth_method="oidc_sso",
            role="ap_manager",
        ),
        delegation=DelegationScope(
            agent_id="agent_invoice_01",
            scope=["invoice:read", "payment:create_draft"],
        ),
        task="process_supplier_invoice",
        allowed_tools=["payment.create_draft"],
        prohibited_operations=["vendor.modify_bank_details", "payment.bypass_approval"],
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
        policy_version="policy_v1",
        ttl_seconds=1800,
    )

    fixed_now = datetime(2026, 12, 15, 15, 0, 0, tzinfo=timezone.utc)
    contract = registry.issue_contract(request, now=fixed_now)
    result = registry.verify_contract(
        contract,
        agent_id="agent_invoice_01",
        tool_name="payment.create_draft",
        now=fixed_now,
    )
    if not result.valid:
        raise RuntimeError(f"Sample verification failed: {result}")

    sample_path.write_text(json.dumps(contract.model_dump(mode="json"), indent=2) + "\n", encoding="utf-8")
    print(f"Wrote and verified signed sample CBIC: {sample_path}")


if __name__ == "__main__":
    main()
