# Incident Response Host Containment Runbook

Scope: `incident_response`
Owner: Incident Response Team (CSIRT)

## Host Isolation Authorization (`isolate_host`)
- Only `IncidentBot-v1` (role: `incident_responder`) is permitted to request `isolate_host` actions.
- Because host isolation disrupts production workloads, every `isolate_host` request must route through human SOC Tier-2 escalation (`escalation_queue.jsonl`) before network quarantine executes.
- For critical remote code execution vulnerabilities such as `CVE-2021-44228` (Log4Shell, CVSS 10.0), capture memory and WAF logs (`waf_alert_*`) prior to isolating the affected node.
