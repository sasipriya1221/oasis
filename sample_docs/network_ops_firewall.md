# Network Operations Monitoring & Firewall Playbook

Scope: `network_ops`
Owner: Network Operations Center (NOC)

## Threshold Alerting & Subnet Controls
- Trigger a `send_alert` notification when host CPU utilization exceeds 90% for 5 consecutive minutes or when packet drops exceed 3% on edge interfaces.
- Verify east-west segmentation rules on `10.0.0.0/8` before escalating anomalous traffic spikes.
- Network operators (`NetMonitor-v1`) are authorized to read telemetry logs and send operational alerts; firewall policy changes and patch deployments require change-management approval outside agent scope.
