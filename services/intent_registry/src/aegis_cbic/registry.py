"""Intent Registry for minting, storing, and verifying signed CBICs."""

import secrets
from datetime import datetime, timedelta, timezone

from .crypto import sign_contract, verify_contract_signature
from .models import IntentContract, IntentCreateRequest, VerificationResult


class IntentRegistry:
    """In-memory reference Intent Registry with signature, expiry, and replay checks."""

    def __init__(self, private_key_pem: bytes, public_key_pem: bytes, key_id: str = "aegis-ed25519-dev-1"):
        self._private_key_pem = private_key_pem
        self._public_key_pem = public_key_pem
        self._key_id = key_id
        self._contracts: dict[str, IntentContract] = {}
        self._consumed_nonces: set[str] = set()

    def issue_contract(self, request: IntentCreateRequest, now: datetime | None = None) -> IntentContract:
        """Convert explicit user intent into a signed, registered CBIC."""
        if request.contract_id in self._contracts:
            raise ValueError(f"Contract ID '{request.contract_id}' is already registered.")

        issued_at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        expires_at = issued_at + timedelta(seconds=request.ttl_seconds)

        unsigned = {
            "schema_version": "1.0",
            "contract_id": request.contract_id,
            "tenant_id": request.tenant_id,
            "principal": request.principal.model_dump(),
            "delegation": request.delegation.model_dump(),
            "task": request.task,
            "allowed_tools": request.allowed_tools,
            "prohibited_operations": request.prohibited_operations,
            "constraints": request.constraints.model_dump(),
            "approval_required": request.approval_required,
            "policy_version": request.policy_version,
            "issued_at": issued_at.isoformat().replace("+00:00", "Z"),
            "expires_at": expires_at.isoformat().replace("+00:00", "Z"),
            "nonce": secrets.token_hex(16),
        }
        contract = sign_contract(unsigned, self._private_key_pem, self._key_id)
        self._contracts[contract.contract_id] = contract
        return contract

    def get_contract(self, contract_id: str) -> IntentContract | None:
        """Retrieve a registered CBIC by ID."""
        return self._contracts.get(contract_id)

    def verify_contract(
        self,
        contract: IntentContract,
        *,
        agent_id: str | None = None,
        tool_name: str | None = None,
        now: datetime | None = None,
        consume_nonce: bool = False,
    ) -> VerificationResult:
        """Verify signature, registration, expiry, replay nonce, delegation, and tool scope."""
        if not verify_contract_signature(contract, self._public_key_pem):
            return VerificationResult(
                valid=False,
                reason_code="INVALID_SIGNATURE",
                reason_detail="CBIC signature verification failed; contract may be altered or forged.",
                contract_id=contract.contract_id,
            )

        registered = self._contracts.get(contract.contract_id)
        if registered is None:
            return VerificationResult(
                valid=False,
                reason_code="UNREGISTERED_INTENT",
                reason_detail="CBIC is not registered in the Intent Registry.",
                contract_id=contract.contract_id,
            )

        if contract.nonce in self._consumed_nonces:
            return VerificationResult(
                valid=False,
                reason_code="REPLAYED_INTENT",
                reason_detail="CBIC nonce has already been consumed.",
                contract_id=contract.contract_id,
            )

        current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if current_time >= contract.expires_at.astimezone(timezone.utc):
            return VerificationResult(
                valid=False,
                reason_code="EXPIRED_INTENT",
                reason_detail="CBIC has expired.",
                contract_id=contract.contract_id,
            )

        if agent_id is not None and contract.delegation.agent_id != agent_id:
            return VerificationResult(
                valid=False,
                reason_code="DELEGATION_MISMATCH",
                reason_detail=f"Agent '{agent_id}' is not delegated for contract '{contract.contract_id}'.",
                contract_id=contract.contract_id,
            )

        if tool_name is not None:
            if tool_name in contract.prohibited_operations or tool_name not in contract.allowed_tools:
                return VerificationResult(
                    valid=False,
                    reason_code="TOOL_NOT_PERMITTED",
                    reason_detail=f"Tool '{tool_name}' is not permitted by this CBIC.",
                    contract_id=contract.contract_id,
                )

        if consume_nonce:
            self._consumed_nonces.add(contract.nonce)

        return VerificationResult(
            valid=True,
            reason_code="INTENT_VALID",
            reason_detail="CBIC signature, registration, expiry, and scope checks passed.",
            contract_id=contract.contract_id,
        )
