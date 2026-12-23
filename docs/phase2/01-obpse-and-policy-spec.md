# AEGIS Phase 2 — OBSPE, Provenance & Deterministic Policy

**Workstream:** Cybersecurity Lead (Jeffrey)  
**Scope:** Origin-Bound Sink Parameter Enforcement (OBSPE) and deterministic authorization policy for controlled invoice processing and simulated payments.  
**Blueprint Alignment:** `AEGIS_Unified_Cybersecurity_Blueprint.docx` (Parts 0.5, 1.4, 3.5, 5.5, 7).

---

## 1. OBSPE Sensitive Parameters & Evidence Model

### 1.1 Sensitive Sink Parameters
For `payment.create_draft` (invoice payment), the protected sink parameters are:
- `beneficiary_id` — Vendor/payee identifier.
- `beneficiary_account` — Bank account / payment destination reference.
- `amount` — Payment amount.
- `currency` — ISO-4217 currency code.

### 1.2 Source Classification Rules
Every incoming `SourceReference` carries a `source_type` and `evidence_level`:

| `source_type` | Trust Tier | Description |
| :--- | :--- | :--- |
| `user_explicit` | Trusted | Explicitly supplied by the authenticated user in the task prompt/form. |
| `verified_vendor_registry` | Trusted | Retrieved from Sanjay's authoritative Verified Vendor Registry. |
| `internal_erp` | Trusted | Retrieved from an authenticated internal ERP/accounting record. |
| `external_invoice` | Untrusted | Extracted from an external invoice PDF, email, or attachment. |
| `external_web` | Untrusted | Retrieved from an external webpage or unverified API. |
| `unknown` | Untrusted | No source recorded or lineage broken across LLM transformations. |

### 1.3 Evidence Levels (Uncertainty Preservation)
Following Blueprint Part 1.4, AEGIS preserves three distinct evidence levels plus `unknown`:
1. **`verified_origin`** — Exact source or trusted system supplied the value.
2. **`propagated_influence`** — Value is connected to a source through instrumented extraction/transformation.
3. **`inferred_influence`** — Probabilistic or indirect evidence suggests a source affected the value.
4. **`unknown`** — Missing or untraced provenance.

> [!IMPORTANT]
> **No Fabricated Causation:** AEGIS never upgrades `inferred_influence` or `unknown` to `verified_origin`. Missing critical provenance **never** defaults to trusted; it produces `REVIEW` or `DENY`.

---

## 2. Deterministic Authorization Policy (`ALLOW = I AND D AND P AND S AND A`)

Authorization is evaluated deterministically **outside the LLM**:

| Condition | What Is Evaluated | Failure Outcome |
| :--- | :--- | :--- |
| **I — Valid Intent** | CBIC exists, Ed25519 signature valid, registered, not expired, nonce not replayed. | `DENY` (`INVALID_SIGNATURE`, `UNREGISTERED_INTENT`, `EXPIRED_INTENT`, `MISSING_INTENT`, `REPLAYED_INTENT`) |
| **D — Valid Delegation** | Requesting `agent_id` matches `contract.delegation.agent_id`. | `DENY` (`DELEGATION_MISMATCH`) |
| **P — Tool & Parameter Policy** | `tool_name` in `allowed_tools` and not in `prohibited_operations`; `currency == contract.constraints.currency`; `0 < amount <= maximum_amount`; `beneficiary_id` in `allowed_ids`; `beneficiary_account` in `allowed_accounts`. | `DENY` (`TOOL_NOT_PERMITTED`, `CURRENCY_MISMATCH`, `AMOUNT_LIMIT_EXCEEDED`, `INVALID_AMOUNT`, `BENEFICIARY_MISMATCH`) |
| **S — Source & Provenance (OBSPE)** | Critical parameters have provenance. If `beneficiary_account` or `beneficiary_id` has `unknown` or `inferred_influence` provenance → `REVIEW` (or `DENY` if strict origin is required). If `beneficiary_account` comes from an untrusted source (`external_invoice`) and does not match the `verified_vendor_registry` / CBIC allowlist → `DENY`. | `DENY` or `REVIEW` (`INSUFFICIENT_PROVENANCE`, `UNTRUSTED_BENEFICIARY_SOURCE`) |
| **A — Human Approval** | If `contract.approval_required` is `true` (or policy requires approval), an `APPROVED` decision for the exact `contract_id` + parameter hash must exist. | `REVIEW` (`APPROVAL_REQUIRED`), `DENY` (`APPROVAL_REJECTED`), or fail-closed `DENY` (`APPROVAL_UNAVAILABLE`) |

### Decision Invariants
- **`ALLOW`**: Only returned when **all five** conditions (`I`, `D`, `P`, `S`, `A`) pass.
- **`DENY`**: Hard security violation; **never executes**.
- **`REVIEW`**: Requires human review/approval; **never automatically becomes `ALLOW`** and **never reaches the Execution Broker**.
- **Fail-Closed**: If the policy engine or approval service is unavailable, sensitive operations fail closed (`DENY` / blocked).

---

## 3. Human-Approval Flow & Audit Event Recording

1. When `I`, `D`, `P`, `S` pass and `approval_required` is `true` with no prior approval, the policy engine returns `REVIEW` (`APPROVAL_REQUIRED`) and creates an `ApprovalRequest` bound to the `contract_id` and a SHA-256 hash of the exact proposed arguments (`arguments_hash`).
2. An authenticated human reviewer submits an `ApprovalDecision` (`APPROVED` or `REJECTED`).
3. Approving a different `arguments_hash` (e.g., if the agent later alters the beneficiary or amount) is rejected as a mismatch.
4. Every evaluation emits a structured `AuditEvent` recording `policy_version`, `evaluated_parameters`, `evidence_references`, `decision`, `reason_code`, and `reason_detail`.
