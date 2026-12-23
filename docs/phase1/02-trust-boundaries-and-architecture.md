# AEGIS Phase 1 — Trust Boundaries & Component Architecture

**Workstream:** Cybersecurity Lead (Jeffrey)  
**Scope:** Hybrid SDK + MCP Gateway enforcement architecture for the controlled invoice-processing prototype.  
**Blueprint Alignment:** `AEGIS_Unified_Cybersecurity_Blueprint.docx` (Parts 4, 5, 6, 7).

---

## 1. Hybrid Enforcement Strategy

AEGIS uses a **hybrid** architecture:
1. **Agent-side SDK / Context Capture (Vigesh):** Captures authenticated user task context, source metadata (e.g., invoice file vs. verified vendor registry), and proposed tool-call payloads.
2. **Independent Runtime Gateway Enforcement (Jeffrey — REEG + Policy + CBIC):** Intercepts every protected MCP tool call **outside the LLM**, verifies the signed CBIC, evaluates OBSPE provenance and deterministic policy (`ALLOW = I AND D AND P AND S AND A`), and forwards **only `ALLOW`** decisions to the Execution Broker.

> [!CAUTION]
> **No Direct Credentials for the Agent:** The AI agent and its SDK must never hold payment credentials or direct network access to the mock payment service. Only the **Execution Broker** may invoke the mock payment tool.

---

## 2. Trust Boundaries & Component Architecture

```mermaid
flowchart TB
    subgraph TB1["Trust Boundary 1: User & Identity"]
        U["Enterprise User"]
        IDP["Identity Provider / Auth Context"]
        U -->|"Authenticates + Submits Explicit Task"| IDP
    end

    subgraph TB2["Trust Boundary 2: Untrusted External Data"]
        INV["External Invoice (PDF / Email / Text)\n[UNTRUSTED SOURCE]"]
    end

    subgraph TB3["Trust Boundary 3: Agent Runtime (Untrusted Planner)"]
        AGENT["AI Agent (LLM)\n[NO PAYMENT CREDENTIALS]"]
        SDK["Agent Context & Source Wrapper\n(Vigesh)"]
        AGENT <--> SDK
    end

    subgraph TB4["Trust Boundary 4: AEGIS Control Plane & Gateway (Trusted)"]
        IR["Intent Registry\n(Creates & Signs CBIC)"]
        MCP_GW["REEG / MCP Gateway\n(Intercepts Tool Calls)"]
        OBSPE["OBSPE & Provenance Engine\n(Source Classification)"]
        POL["Deterministic Policy Engine\n(ALLOW / DENY / REVIEW)"]
        APP["Approval Service\n(Human-in-the-Loop)"]
        AUD["Audit Service\n(Tamper-Evident Logs)"]
    end

    subgraph TB5["Trust Boundary 5: Protected Execution Boundary (Sanjay)"]
        EB["Execution Broker\n(Sole Credential Holder)"]
        PAY["Mock Payment Service\n(Isolated Network)"]
        VM["Verified Vendor Registry\n[TRUSTED SOURCE]"]
        EB -->|"Authenticated Call"| PAY
    end

    subgraph TB6["Trust Boundary 6: Security Visibility (Nisha)"]
        UI["Security Status & Audit Dashboard\n(Renders Backend Decisions Only)"]
    end

    IDP -->|"Explicit Intent + User Identity"| IR
    IR -->|"Signed CBIC"| MCP_GW
    INV -->|"Untrusted Content"| AGENT
    VM -->|"Trusted Reference Data"| OBSPE
    SDK -->|"Proposed MCP Tool Call + Source Refs"| MCP_GW
    MCP_GW --> OBSPE
    MCP_GW --> POL
    OBSPE --> POL
    POL -->|"REVIEW"| APP
    POL -->|"ALLOW only"| EB
    MCP_GW --> AUD
    POL --> AUD
    EB --> AUD
    AUD -->|"Backend Decisions & Evidence"| UI
```

---

## 3. Trust Boundary Definitions

| Boundary | From → To | Security Requirement |
| :--- | :--- | :--- |
| **TB-1: Identity** | User → Identity Provider → Intent Registry | User must be authenticated before an explicit task can be converted into a signed CBIC. |
| **TB-2: External Data** | External Invoice → Agent | All invoice content is classified as **untrusted external input**; it can never create or modify a CBIC. |
| **TB-3: Agent → Gateway** | Agent SDK → REEG / MCP Gateway | Agent proposes tool calls with source references, but cannot self-authorize or skip the gateway. |
| **TB-4: Gateway → Policy/OBSPE** | MCP Gateway → Policy Engine & OBSPE | Policy evaluation is deterministic and runs outside the LLM. Policy/audit unavailability fails closed. |
| **TB-5: Gateway → Execution** | REEG → Execution Broker → Mock Payment | Only `ALLOW` reaches the Execution Broker. `DENY` and `REVIEW` never execute. Direct agent-to-payment access is blocked at network/credential level. |
| **TB-6: Audit → UI** | Audit Service → Security Dashboard | Dashboard renders only backend-recorded decisions, reasons, and provenance confidence labels—never fabricated UI states. |

---

## 4. Team Responsibilities & Integration Interfaces

| Team Member | Role | Phase 1–3 Responsibilities |
| :--- | :--- | :--- |
| **Jeffrey** | Cybersecurity Lead | Threat model, trust boundaries, CBIC schema & signing, OBSPE provenance rules, deterministic policy (`ALLOW/DENY/REVIEW`), REEG MCP gateway enforcement, security test suite. |
| **Vigesh** | AI Agent Lead | Stable proposed-action payload format, agent-side context capture, attaching source/provenance references from invoice ingestion into proposed tool calls. |
| **Sanjay** | Backend & Execution Lead | Identity context, Verified Vendor Registry, Execution Broker, Mock Payment Service, credential & network isolation ensuring the agent cannot call the payment endpoint directly. |
| **Nisha** | Frontend / UI Lead | Security-status display area & audit timeline rendering **only** backend-returned decisions, machine-readable reasons, correlation IDs, and provenance labels. |
