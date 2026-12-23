# AEGIS — Cybersecurity Phase (Mergeable Plugin)

**Workstream:** Cybersecurity Lead (Jeffrey)  
**Scope:** Runtime security architecture for controlled invoice processing and simulated payments (CBIC, OBSPE, Deterministic Policy, REEG, Execution Broker, and Durable Audit).

---

## Install as a Mergeable Python Plugin

Install directly from this repository (editable or from GitHub) with no manual `PYTHONPATH` setup:

```bash
pip install -e .
# or from GitHub:
pip install "git+https://github.com/jeffrey-theog06/AEGIS_Cyber_Phase.git"
```

### Quick Integration Example (for Backend / Agent / UI)

```python
from aegis_cyber import AegisSecurityPlugin
from aegis_cbic import (
    BeneficiaryConstraint,
    ContractConstraints,
    DelegationScope,
    IntentCreateRequest,
    PrincipalIdentity,
)
from aegis_policy import ProposedToolCall, SourceReference

# 1. Initialize the plugin
aegis = AegisSecurityPlugin.create_default()
aegis.register_tool_manifest("payment.create_draft", "sha256:manifest-v1")

# 2. Backend mints a signed CBIC from explicit user intent
contract = aegis.issue_intent(IntentCreateRequest(...))

# 3. Agent proposes a tool call -> intercepted by REEG
decision = aegis.authorize_and_execute(ProposedToolCall(...), presented_manifest_hash="sha256:manifest-v1")
# decision.decision is "ALLOW" | "DENY" | "REVIEW"

# 4. UI / Audit timeline
timeline = aegis.get_audit_timeline(correlation_id=decision.correlation_id)
```

---

## Deliverables Included

- **Phase 1 — Security Foundation & Intent Model:**
  - [Threat Model & Attack Surface](docs/phase1/01-threat-model.md)
  - [Trust Boundaries & Architecture](docs/phase1/02-trust-boundaries-and-architecture.md)
  - [Agent, Gateway & Backend Interface Specs](docs/phase1/03-interface-specifications.md)
  - [CBIC JSON Schema](schemas/cbic.schema.json) & [Signed Sample CBIC](schemas/samples/cbic-sample-invoice-payment.json)
  - `aegis_cbic` ([services/intent_registry](services/intent_registry))
- **Phase 2 — OBSPE, Provenance & Deterministic Policy:**
  - [OBSPE & Policy Spec](docs/phase2/01-obpse-and-policy-spec.md)
  - [Audit Event JSON Schema](schemas/audit-event.schema.json)
  - `aegis_policy` ([services/policy_engine](services/policy_engine))
- **Phase 3 — REEG, Execution Enforcement & Security Validation:**
  - `aegis_audit` ([services/audit_service](services/audit_service))
  - `aegis_broker` ([services/execution_broker](services/execution_broker))
  - `aegis_gateway` ([services/gateway](services/gateway))
  - `aegis_cyber` ([services/plugin](services/plugin))
  - [Security Test Report](docs/phase3/01-security-test-report.md) & [Benchmark](benchmarks/invoice_security_benchmark.py)

---

## Running All Tests & Benchmark

```powershell
python -m unittest discover -s services\intent_registry\tests -v
python -m unittest discover -s services\policy_engine\tests -v
python -m unittest discover -s services\gateway\tests -v
python -m unittest discover -s services\plugin\tests -v
python benchmarks\invoice_security_benchmark.py
```
