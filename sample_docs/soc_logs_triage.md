# SOC Firewall Log Triage Runbook

Scope: `soc_logs`
Owner: SOC Tier-1 / Threat Hunting

## Outbound Port 443 Exfiltration Indicators
- Inspect `index=main sourcetype=sentinelguard` and egress firewall logs for sustained outbound connections on TCP port 443 to uncategorized external IPs.
- Flag any host transferring more than 250 MB in 10 minutes or beaconing at fixed intervals (< 5% jitter).
- Always attach a concrete log artifact identifier (for example `firewall_log_2024` or a Splunk event ID) as evidence before invoking `flag_ip` or `send_alert`.
- Threat hunters may read logs, flag suspicious IPs, and dispatch alerts, but must escalate host isolation requests to Incident Response.
