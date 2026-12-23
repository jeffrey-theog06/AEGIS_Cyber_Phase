"""AEGIS Context-Bound Intent Contract (CBIC) reference implementation."""

from .crypto import (
    canonical_payload_bytes,
    generate_ed25519_keypair,
    sign_contract,
    verify_contract_signature,
)
from .models import (
    BeneficiaryConstraint,
    ContractConstraints,
    ContractSignature,
    DelegationScope,
    IntentContract,
    IntentCreateRequest,
    PrincipalIdentity,
    VerificationResult,
)
from .registry import IntentRegistry

__all__ = [
    "BeneficiaryConstraint",
    "ContractConstraints",
    "ContractSignature",
    "DelegationScope",
    "IntentContract",
    "IntentCreateRequest",
    "IntentRegistry",
    "PrincipalIdentity",
    "VerificationResult",
    "canonical_payload_bytes",
    "generate_ed25519_keypair",
    "sign_contract",
    "verify_contract_signature",
]
