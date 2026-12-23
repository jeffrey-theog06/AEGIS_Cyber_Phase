"""Canonical serialization and Ed25519 signing/verification for CBIC."""

import base64
import json
from typing import Any

from Crypto.PublicKey import ECC
from Crypto.Signature import eddsa

from .models import ContractSignature, IntentContract


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    """Generate a new Ed25519 (private_pem, public_pem) keypair."""
    key = ECC.generate(curve="Ed25519")
    private_pem = key.export_key(format="PEM").encode("utf-8")
    public_pem = key.public_key().export_key(format="PEM").encode("utf-8")
    return private_pem, public_pem


def canonical_payload_bytes(contract_dict: dict[str, Any]) -> bytes:
    """Serialize a CBIC dictionary deterministically, excluding its signature."""
    payload = {k: v for k, v in contract_dict.items() if k != "signature"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return canonical.encode("utf-8")


def sign_contract(
    unsigned_contract: dict[str, Any],
    private_key_pem: bytes,
    key_id: str,
) -> IntentContract:
    """Sign an unsigned CBIC dictionary with Ed25519 and return an IntentContract."""
    key = ECC.import_key(private_key_pem)
    signer = eddsa.new(key, "rfc8032")
    payload_bytes = canonical_payload_bytes(unsigned_contract)
    sig_bytes = signer.sign(payload_bytes)
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

    signed_dict = {
        **unsigned_contract,
        "signature": ContractSignature(
            algorithm="Ed25519",
            key_id=key_id,
            value=sig_b64,
        ).model_dump(),
    }
    return IntentContract.model_validate(signed_dict)


def verify_contract_signature(contract: IntentContract, public_key_pem: bytes) -> bool:
    """Verify the Ed25519 signature of an IntentContract. Returns False on any mismatch."""
    try:
        key = ECC.import_key(public_key_pem)
        verifier = eddsa.new(key, "rfc8032")
        payload_bytes = canonical_payload_bytes(contract.model_dump(mode="json"))
        sig_bytes = base64.b64decode(contract.signature.value.encode("ascii"), validate=True)
        verifier.verify(payload_bytes, sig_bytes)
        return True
    except (ValueError, TypeError):
        return False
