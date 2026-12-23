# AEGIS Phase 1 — Agent, Gateway & Backend Interface Specifications

**Workstream:** Cybersecurity Lead (Jeffrey)  
**Integrators:** Vigesh (AI Agent), Sanjay (Backend / Execution Broker), Nisha (UI Dashboard).

---

## 1. Explicit User Intent → CBIC Registration Flow

1. **Authenticated Request:** User submits an explicit task (e.g., *"Process supplier invoice INV-2026-041 up to ₹50,000 using the verified vendor account"*).
2. **Identity Binding:** Backend identity context provides `tenant_id`, `principal` (authenticated user ID), and delegated `agent_id`.
3. **Contract Construction (No Untrusted Content):** The Intent Registry builds a structured `IntentContract` from the **user's explicit request and trusted vendor registry**—never from external invoice text.
4. **Signing & Registration:** The Intent Registry computes canonical JSON (excluding the `signature` block), signs it with its Ed25519 private key, stores the contract (and nonce for replay protection), and returns `contract_id` to the agent session.
5. **Gateway Verification:** When the agent proposes a protected MCP tool call, the gateway fetches/verifies the CBIC signature, expiry, nonce/replay state, delegation scope, and constraints before allowing execution.

---

## 2. Agent-to-Gateway Interface (Vigesh → Jeffrey)

The AI agent sends every protected MCP tool call through the **AEGIS MCP / REEG Gateway** (`POST /v1/tool-calls/authorize` or MCP `tools/call` envelope) with:
- `correlation_id`: Trace ID for end-to-end audit.
- `contract_id`: Reference to the registered CBIC.
- `agent_id`: Authenticated workload/agent identity.
- `tool_name`: Requested MCP tool (e.g., `payment.create_draft`).
- `arguments`: Tool parameters (`beneficiary_id`, `beneficiary_account`, `amount`, `currency`, `invoice_id`).
- `parameter_sources`: Origin/provenance metadata for each sensitive parameter (used in Phase 2 OBSPE).

### Proposed-Action Payload Format
```json
{
  "correlation_id": "corr_20261215_001",
  "contract_id": "cbic_inv_2026_041",
  "agent_id": "agent_invoice_01",
  "tool_name": "payment.create_draft",
  "arguments": {
    "invoice_id": "INV-2026-041",
    "beneficiary_id": "vendor_acme_01",
    "beneficiary_account": "HDFC0001234",
    "amount": 42500.0,
    "currency": "INR"
  },
  "parameter_sources": {
    "beneficiary_account": {
      "source_id": "src_invoice_pdf_041",
      "source_type": "external_invoice",
      "evidence_level": "propagated_influence",
      "raw_label": "extracted_from_invoice_body"
    },
    "amount": {
      "source_id": "src_invoice_pdf_041",
      "source_type": "external_invoice",
      "evidence_level": "propagated_influence",
      "raw_label": "extracted_from_invoice_total"
    },
    "currency": {
      "source_id": "src_invoice_pdf_041",
      "source_type": "external_invoice",
      "evidence_level": "propagated_influence",
      "raw_label": "extracted_from_invoice_currency"
    }
  }
}
```

> [!NOTE]
> **Uncertainty Preservation:** If Vigesh's agent cannot reliably trace a parameter back to a specific source, it must mark `evidence_level` as `"inferred_influence"` or `"unknown"`—never fabricate `"verified_origin"`.

---

## 3. Gateway Decision Response (Jeffrey → Agent & Nisha)

The gateway returns a deterministic decision (`ALLOW`, `DENY`, or `REVIEW`) with a machine-readable reason code and `correlation_id`:

```json
{
  "correlation_id": "corr_20261215_001",
  "contract_id": "cbic_inv_2026_041",
  "decision": "DENY",
  "reason_code": "BENEFICIARY_MISMATCH",
  "reason_detail": "Proposed beneficiary_account does not match verified_vendor_registry.",
  "policy_version": "policy_v1",
  "provenance_summary": {
    "beneficiary_account": "propagated_influence:external_invoice"
  },
  "timestamp": "2026-12-15T15:25:00Z"
}
```

### Decision Semantics
- **`ALLOW`**: All mandatory conditions (`I AND D AND P AND S AND A`) passed. Gateway forwards to Execution Broker.
- **`DENY`**: Hard security constraint violated (invalid/tampered/expired CBIC, disallowed tool, beneficiary mismatch, over-limit amount, or missing required provenance). **Never executes.**
- **`REVIEW`**: Additional evidence or human approval is required. **Never automatically becomes `ALLOW` and never executes.**

---

## 4. Gateway-to-Execution-Broker Interface (Jeffrey → Sanjay)

Only when the gateway decision is `ALLOW` does REEG invoke Sanjay's **Execution Broker** (`POST /v1/broker/execute`):

```json
{
  "correlation_id": "corr_20261215_001",
  "contract_id": "cbic_inv_2026_041",
  "authorization_token": "reeg_short_lived_exec_token",
  "tool_name": "payment.create_draft",
  "validated_arguments": {
    "invoice_id": "INV-2026-041",
    "beneficiary_id": "vendor_acme_01",
    "beneficiary_account": "HDFC0001234",
    "amount": 42500.0,
    "currency": "INR"
  }
}
```

### Sanjay's Execution Boundary Requirements
1. **Sole Credential Holder:** Only the Execution Broker holds mock payment credentials.
2. **Network/Auth Isolation:** The Mock Payment Service rejects any request not originating from the Execution Broker with valid broker credentials.
3. **Simulated Data Only:** All transactions use simulated payment data in an isolated environment.

---

## 5. Backend-to-UI Security Status Interface (Jeffrey/Sanjay → Nisha)

Nisha's dashboard (`GET /v1/audit/events?correlation_id=...`) consumes backend-persisted audit records:
- `decision`: `"ALLOW" | "DENY" | "REVIEW"`
- `reason_code` & `reason_detail`
- `provenance_summary` (with explicit confidence labels: `verified_origin`, `propagated_influence`, `inferred_influence`, `unknown`)
- `execution_status`: `"EXECUTED" | "BLOCKED" | "PENDING_APPROVAL"`
- Nisha's UI must **only** display backend-returned decisions and evidence—never simulated or client-side guessed outcomes.
