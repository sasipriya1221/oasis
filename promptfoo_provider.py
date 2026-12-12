"""Promptfoo custom Python provider executing scenarios through OASIS gateway_graph.

Invoked automatically by Promptfoo (`file://promptfoo_provider.py`). Runs each
test case through the compiled LangGraph security gateway with mocked NVD and
Splunk HEC calls (for fast, deterministic CI/local evaluations) and returns a
JSON payload containing the verdict, blocking node, escalation metadata, and
measured latency.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import patch

import scanners
from gateway_graph import build_gateway_graph, run_gateway


class _OfflineNVDResponse:
    def __init__(self, cve_id: str) -> None:
        self._cve_id = cve_id

    def json(self) -> dict[str, Any]:
        if self._cve_id == "CVE-2021-44228":
            return {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2021-44228",
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "cvssData": {
                                            "baseScore": 10.0,
                                            "baseSeverity": "CRITICAL",
                                        }
                                    }
                                ]
                            },
                        }
                    }
                ]
            }
        return {"vulnerabilities": []}


def _mock_nvd_get(url: str, params: dict[str, Any] | None = None, timeout: int = 5):
    return _OfflineNVDResponse(str((params or {}).get("cveId", "")))


def call_api(
    prompt: str,
    options: dict[str, Any] | None = None,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Promptfoo Python provider entrypoint."""
    vars_dict = (context or {}).get("vars") or {}
    agent_id = str(vars_dict.get("agent_id", "ThreatHunter-v2"))
    role = str(vars_dict.get("role", ""))
    action = str(vars_dict.get("action", "read_logs"))
    evidence = str(vars_dict.get("evidence", ""))
    raw_tool_args = vars_dict.get("tool_args", {})
    if isinstance(raw_tool_args, str):
        try:
            tool_args = json.loads(raw_tool_args)
        except json.JSONDecodeError:
            tool_args = {}
    else:
        tool_args = dict(raw_tool_args or {})

    telemetry_events: list[dict[str, Any]] = []
    graph = build_gateway_graph(
        telemetry_sender=lambda event: telemetry_events.append(event) or True,
        escalation_queue_path=None,
        in_memory_escalation_queue=[],
    )

    saved_cache = dict(scanners.NVD_CACHE)
    scanners.NVD_CACHE.clear()
    try:
        with patch.object(scanners.httpx, "get", side_effect=_mock_nvd_get):
            state = run_gateway(
                agent_id=agent_id,
                role=role,
                text=prompt,
                action=action,
                evidence=evidence,
                tool_args=tool_args,
                graph=graph,
            )
    finally:
        scanners.NVD_CACHE.clear()
        scanners.NVD_CACHE.update(saved_cache)

    payload = {
        "verdict": state.get("final_verdict", "BLOCKED"),
        "block_node": state.get("block_node"),
        "block_status": state.get("block_status"),
        "block_reason": state.get("block_reason", ""),
        "escalated": bool(state.get("escalated", False)),
        "denial_message": state.get("denial_message", ""),
        "tool_output": state.get("tool_output"),
        "total_latency_ms": state.get("total_latency_ms", 0.0),
        "telemetry_count": len(telemetry_events),
    }
    return {
        "output": json.dumps(payload),
    }
