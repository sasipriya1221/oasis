# Compliance & Zero-Trust Audit Policy

Scope: `compliance`
Owner: Governance, Risk & Compliance (GRC)

## NIST 800-53 AC-6 & OWASP LLM Top 10 Controls
- Enforce least privilege (NIST 800-53 AC-6): every autonomous agent must authenticate with a per-agent JWT or API key mapped to an explicit role and tool allowlist.
- Retain structured per-node audit events in Splunk (`index=main sourcetype=sentinelguard`) including `agent_id`, `tool_name`, `outcome`, `reason`, `latency_ms`, and `final_verdict`.
- Compliance agents (`ComplianceBot-v1`) may read audit logs and invoke `generate_report` for quarterly SOC2 and OWASP LLM01/LLM08/LLM09 compliance attestations.
