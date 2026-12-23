"""Origin-Bound Sink Parameter Enforcement (OBSPE) evaluator."""

from dataclasses import dataclass

from aegis_cbic.models import IntentContract

from .models import DecisionOutcome, ProposedToolCall, SourceReference

TRUSTED_SOURCE_TYPES = frozenset({"user_explicit", "verified_vendor_registry", "internal_erp"})
SENSITIVE_PAYMENT_PARAMS = ("beneficiary_id", "beneficiary_account", "amount", "currency")


@dataclass(frozen=True)
class OBSPEAssessment:
    """Result of evaluating parameter provenance without fabricating causal certainty."""

    passed: bool
    outcome_on_failure: DecisionOutcome
    reason_code: str
    reason_detail: str


def _is_missing_or_untraced(ref: SourceReference | None) -> bool:
    return ref is None or ref.source_type == "unknown" or ref.evidence_level == "unknown"


def evaluate_obpse(tool_call: ProposedToolCall, contract: IntentContract) -> OBSPEAssessment:
    """Evaluate OBSPE provenance requirements for sensitive payment parameters."""
    sources = tool_call.parameter_sources

    # Missing or unknown provenance on critical parameters must never be assumed trusted.
    for param in SENSITIVE_PAYMENT_PARAMS:
        if param in tool_call.arguments and _is_missing_or_untraced(sources.get(param)):
            return OBSPEAssessment(
                passed=False,
                outcome_on_failure="REVIEW",
                reason_code="INSUFFICIENT_PROVENANCE",
                reason_detail=f"Missing or unknown provenance for sensitive parameter '{param}'.",
            )

    beneficiary_account_ref = sources.get("beneficiary_account")
    beneficiary_id_ref = sources.get("beneficiary_id")

    # Preserve uncertainty: inferred_influence cannot satisfy strict verified-origin requirements.
    for param_name, ref in (("beneficiary_id", beneficiary_id_ref), ("beneficiary_account", beneficiary_account_ref)):
        if ref is not None and ref.evidence_level == "inferred_influence":
            return OBSPEAssessment(
                passed=False,
                outcome_on_failure="REVIEW",
                reason_code="INSUFFICIENT_PROVENANCE",
                reason_detail=(
                    f"Parameter '{param_name}' only has inferred_influence provenance; "
                    "human review required."
                ),
            )

    # Check if the CBIC requires a verified_origin from a trusted source for beneficiary.
    required_source = contract.constraints.beneficiary.required_source
    if beneficiary_account_ref is not None:
        is_trusted_source = beneficiary_account_ref.source_type in TRUSTED_SOURCE_TYPES
        is_verified_level = beneficiary_account_ref.evidence_level == "verified_origin"
        if required_source == "verified_vendor_registry" and not (is_trusted_source and is_verified_level):
            # If the account came from an untrusted external invoice, require review even if
            # parameter values happened to match, or deny if values already mismatched in P.
            return OBSPEAssessment(
                passed=False,
                outcome_on_failure="REVIEW",
                reason_code="UNTRUSTED_BENEFICIARY_SOURCE",
                reason_detail=(
                    f"beneficiary_account came from '{beneficiary_account_ref.source_type}' "
                    f"({beneficiary_account_ref.evidence_level}), not verified_vendor_registry."
                ),
            )

    return OBSPEAssessment(
        passed=True,
        outcome_on_failure="ALLOW",
        reason_code="OBSPE_VERIFIED",
        reason_detail="All sensitive parameters have acceptable provenance.",
    )
