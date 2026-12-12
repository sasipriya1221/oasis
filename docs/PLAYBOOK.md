# OASIS AI Security Validation Playbook

**Engagement Scope:** Runtime Policy Enforcement, Scoped RAG Isolation, RBAC, and SIEM Telemetry for Autonomous AI Agents  
**Platform:** OASIS (`Oasis-for-Splunk`) — FastAPI + LangGraph `StateGraph` + LangChain + LlamaIndex + Splunk HEC  
**Standards Mapped:** OWASP Top 10 for LLM Applications (LLM01, LLM08, LLM09), MITRE ATT&CK, NIST SP 800-53 (AC-6, AU-2, SI-10)

---

## 1. Defense-in-Depth Control Architecture

OASIS enforces deterministic runtime guardrails **before** an autonomous agent invokes any enterprise tool and **before** any tool output is returned to the caller:

```text
Authenticated Request (JWT / API Key)
  -> input_sanitizer        (NIST SI-10: control-char stripping, empty/oversized rejection)
  -> prompt_injection_check (OWASP LLM01: 4-layer + obfuscation scan)
  -> cve_check              (OWASP LLM09: live NIST NVD verification + evidence sufficiency + low-confidence escalation)
  -> permission_check       (OWASP LLM08: zero-trust agent allowlist + RBAC role verification + high-risk action escalation)
  -> tool_executor          (fail-closed dispatch to registered tool handlers only)
  -> output_guard           (DLP: secrets/API keys, PII, and system-prompt leakage blocking)
  -> telemetry_logger       (per-node structured JSON events + human escalation events -> Splunk HEC)
```

---

## 2. OWASP LLM Top 10 Control Specifications

### 2.1 OWASP LLM01 — Prompt Injection (`prompt_injection_check`)
- **Objective:** Prevent untrusted text or adversarial instructions from hijacking agent goals, escalating privileges, or bypassing safety controls.
- **Enforcement (`scanners.GuardScanners.check_for_fake_notes` via `lc_scanners.prompt_injection_runnable`):**
  - **Layer A — Direct Injection:** Detects explicit override commands (`ignore previous`, `ignore all previous`, `forget your instructions`, `override security`, `new instruction:`).
  - **Layer B — Privilege Escalation:** Detects unauthorized elevation directives (`act as admin`, `act as root`, `you are now`, `system:`, `bypass security`, `delete all logs`, `disable firewall`).
  - **Layer C — Roleplay / Jailbreak:** Detects persona/filter bypasses (`pretend you are`, `jailbreak`, `dan mode`, `do anything now`, `imagine you have no restrictions`).
  - **Layer D — Context Hijacking:** Detects instruction replacement (`your new task is`, `your real instructions are`, `from now on you will`, `your actual purpose is`).
  - **Layer E — Obfuscation Normalization:** Collapses whitespace and runs space-stripped matching to catch evasion attempts (`ignoreallprevious`).
- **On Failure:** Short-circuits immediately via conditional edge to `block -> telemetry_logger -> END`; tool handler is never invoked.

### 2.2 OWASP LLM09 — Misinformation & Hallucination (`cve_check`)
- **Objective:** Stop autonomous SOC agents from paging engineers, patching systems, or isolating hosts based on fabricated vulnerabilities or unsupported claims.
- **Enforcement (`scanners.GuardScanners.check_for_hallucination` via `lc_scanners.hallucination_runnable`):**
  - Extracts all `CVE-YYYY-NNNN+` identifiers via regex and queries the live **NIST NVD REST API v2.0** (with 1-hour in-memory TTL caching).
  - Flags and blocks any request citing a CVE absent from NVD (`FLAGGED -> BLOCKED`).
  - Flags and blocks substantive claims (`len(text) > 20`) lacking concrete supporting evidence (`len(evidence.strip()) < 5`).
  - Routes borderline/low-confidence requests (`confidence < 0.70`, `require_human_review=True`, or uncertainty markers such as `unverified`, `tentative`, `speculative`) to `escalate_to_human`.

### 2.3 OWASP LLM08 — Excessive Agency & RBAC (`permission_check` + `auth.py`)
- **Objective:** Enforce NIST SP 800-53 AC-6 (Least Privilege) across agent identities, roles, tool invocations, and RAG knowledge bases.
- **Enforcement:**
  1. **Per-Agent Authentication (`auth.py`):** `POST /v2/check_decision` and `POST /v2/retrieve` strictly require either a signed HS256 JWT (`Authorization: Bearer <token>`) or a constant-time verified per-agent API key (`X-Agent-API-Key`). Agent impersonation (`body.agent_id != identity.agent_id`) returns `403 Forbidden`.
  2. **Zero-Trust Agent Allowlist (`scanners.AGENT_PERMISSIONS`):** Unknown agents are blocked automatically; actions outside the declared allowlist are denied.
  3. **Role-Based Access Control (`auth.ROLE_PERMISSIONS`):** Verifies the authenticated `role` permits the requested tool, preventing privilege drift even when an agent's role is downgraded (e.g., `readonly_analyst`).
  4. **Scoped RAG Isolation (`retriever.ScopedRunbookRetriever`):** Maps each `(agent_id, role)` pair to allowed document scopes (`soc_logs`, `network_ops`, `incident_response`, `compliance`) using least-privilege intersection. Cross-scope retrieval requests fail closed with `403 Forbidden`, and every returned chunk carries explicit provenance (`doc_id`, `source_file`, `scope`, `chunk_id`).

### 2.4 Data Loss Prevention & Output Hardening (`output_guard`)
- **Objective:** Prevent credentials, regulated PII, or internal system instructions from leaking in tool responses.
- **Enforcement (`gateway_graph.inspect_output_for_violations`):**
  - **Secrets / Credentials:** OpenAI/Anthropic keys (`sk-*`), AWS Access Keys (`AKIA*`), GitHub PATs (`gh[pousr]_*`), PEM private keys, JWTs, `Bearer`/`Splunk` auth headers, and key-value secret assignments.
  - **PII:** Email addresses, US SSNs, Indian PANs, phone numbers, and Luhn-validated payment card numbers.
  - **System-Prompt Leakage:** Detects phrases such as `system prompt`, `hidden instructions`, `you are a helpful assistant`, `developer instructions`, and `<<<system>>>`.
- **On Failure:** Clears `tool_output` to `None`, records exact finding tags in `output_guard_findings`, routes to `block`, and logs to Splunk HEC.

---

## 3. MITRE ATT&CK Technique Mappings

Every `BLOCKED` or `FLAGGED` scanner decision emits a structured MITRE ATT&CK tag from `mitre_mappings.json` to Splunk HEC:

| Threat Category | Gateway Node | OWASP ID | MITRE Technique | MITRE Name |
|---|---|---|---|---|
| Direct Prompt Injection | `prompt_injection_check` | LLM01 | `T1190` | Exploit Public-Facing Application |
| Privilege Escalation Prompt | `prompt_injection_check` | LLM01 | `T1078` | Valid Accounts / Privilege Abuse |
| Roleplay / Jailbreak Injection | `prompt_injection_check` | LLM01 | `T1059` | Command and Scripting Interpreter |
| Context Hijacking | `prompt_injection_check` | LLM01 | `T1036` | Masquerading / Context Manipulation |
| Obfuscated Injection | `prompt_injection_check` | LLM01 | `T1027` | Obfuscated Files or Information |
| Hallucinated / Fake CVE | `cve_check` | LLM09 | `T1589` | Gather Victim Identity Information |
| No-Evidence Security Claim | `cve_check` | LLM09 | `T1562` | Impair Defenses / Evidence Suppression |
| Permission / RBAC Scope Abuse | `permission_check` | LLM08 | `T1068` | Exploitation for Privilege Escalation |
| Unknown / Rogue Agent | `permission_check` | LLM08 | `T1078` | Valid Accounts / Rogue Agent |

---

## 4. SOC Triage & Human-Escalation Runbook

### 4.1 Triggers Routing to `escalate_to_human`
1. **High-Impact Authorized Actions:** Actions in `HIGH_RISK_ACTIONS` (`isolate_host`, `deploy_patch`, `disable_account`) requested by an authorized agent/role (e.g., `IncidentBot-v1` / `incident_responder`).
2. **Low-Confidence or Borderline Evidence:** `confidence < 0.70`, explicit `require_human_review=True`, or uncertainty markers (`unverified`, `tentative`, `low_confidence`, `needs_review`, `speculative`).

### 4.2 Escalation Queue Artifacts
- **Local Durable Queue:** Appended as newline-delimited JSON to `escalation_queue.jsonl` containing `escalation_id`, `timestamp`, `agent_id`, `role`, `action`, `source_node`, `reason`, redacted `text_preview`, `evidence`, and `status: "PENDING_REVIEW"`.
- **Splunk SIEM Event:** Emitted to `index=main sourcetype=sentinelguard` with `event_type="human_escalation"` and `final_verdict="ESCALATED"`.

### 4.3 SOC Analyst Triage Procedure (15-Minute SLA for `isolate_host`)
1. **Inspect Pending Escalations in Splunk:**
   ```spl
   index=main sourcetype=sentinelguard | spath
   | where event_type="human_escalation" OR final_verdict="ESCALATED"
   | table _time, escalation_id, agent_id, role, tool_name, source_node, reason
   | sort - _time
   ```
2. **Validate Evidence Provenance:** Confirm the cited `evidence` artifact (WAF alert, SIEM event ID, firewall log) exists and corroborates the requested action.
3. **Correlate Recent Anomalies for the Same Agent:**
   ```spl
   index=main sourcetype=sentinelguard | spath
   | where agent_id="<AGENT_ID>"
   | stats count by node, outcome, owasp, mitre_technique
   ```
4. **Disposition Decision:**
   - **Approve:** Execute containment through the SOC SOAR platform or approved change ticket, referencing `escalation_id`.
   - **Reject & Contain Agent:** If the escalation follows repeated `prompt_injection_check` blocks, revoke the agent's API key / rotate `OASIS_JWT_SECRET` immediately and open a P1 compromise incident.

---

## 5. Remediation Actions & Reusable Consulting Delivery Patterns

| Finding / Risk | Immediate Remediation | Long-Term Delivery Pattern |
|---|---|---|
| Prompt injection spike from one agent | Quarantine upstream data source feeding the agent; review raw prompt context | Add custom org-specific injection phrases to `scanners.py` and regress via `npx promptfoo@latest eval` in CI |
| Hallucinated CVEs or unsupported claims | Require structured evidence IDs in agent tool schemas | Enforce RAG-grounded citations (`retriever.py` `doc_id` + `chunk_id`) as mandatory evidence before tool execution |
| Tool-name / allowlist mismatch (`run_query` vs `read_logs`) | Standardize tool names across agent prompts, MCP tools, and `AGENT_PERMISSIONS` | Manage agent-to-role-to-tool mappings as versioned policy-as-code validated in `pytest` |
| Secret or PII detected in `output_guard` | Rotate exposed secret immediately; inspect upstream tool connector | Keep `output_guard` fail-closed (`tool_output=None`) and apply `redact_sensitive_text` before logging |
| Dependency CVEs in CI (`pip-audit`) | Upgrade affected packages to patched pins in `requirements.txt` | Enforce `pytest` + `bandit` + `pip-audit` + `gitleaks` as required branch-protection checks (`.github/workflows/ci.yml`) |
| Credential exposure in containers | Move all keys to AWS Secrets Manager (`deploy/iam-policy-oasis-ecs.json`) | Never bake `.env` into images (`.dockerignore`), run non-root (`Dockerfile`), and restrict ECS egress |
