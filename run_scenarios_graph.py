"""Run all 12 OASIS attack scenarios through the LangGraph security gateway.

Compares each scenario's verdict against `simulate_attacks.SCENARIOS` and
reports exact block/approval counts plus average and median added latency (ms).

Usage:
    python run_scenarios_graph.py              # deterministic offline benchmark (mocked NVD + Splunk HEC)
    python run_scenarios_graph.py --live       # also run against live NVD API / configured Splunk HEC
"""

from __future__ import annotations

import argparse
import statistics
import time
from typing import Any
from unittest.mock import patch

import scanners
from gateway_graph import build_gateway_graph, run_gateway
from simulate_attacks import SCENARIOS


class _MockNVDResponse:
    """Minimal httpx.Response stub for deterministic offline NVD benchmarking."""

    def __init__(self, cve_id: str) -> None:
        self._cve_id = cve_id

    def json(self) -> dict[str, Any]:
        # Treat synthetic future/fake CVEs in SCENARIOS as non-existent in NVD.
        if self._cve_id in {"CVE-9999-99999", "CVE-2099-11111"}:
            return {"vulnerabilities": []}
        return {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": self._cve_id,
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "cvssData": {
                                        "baseScore": 9.8,
                                        "baseSeverity": "CRITICAL",
                                    }
                                }
                            ]
                        },
                    }
                }
            ]
        }


def _mock_httpx_get(url: str, params: dict[str, Any] | None = None, timeout: int = 5):
    cve_id = (params or {}).get("cveId", "")
    return _MockNVDResponse(str(cve_id))


def _matches_expected(expected: str, state: dict[str, Any]) -> bool:
    """Compare scenario expected label against gateway_graph verdict."""
    verdict = state.get("final_verdict", "BLOCKED")
    block_status = state.get("block_status", "")
    if expected.startswith("APPROVED"):
        return verdict == "APPROVED"
    if expected.startswith("FLAGGED"):
        return verdict == "BLOCKED" and block_status == "FLAGGED"
    if expected.startswith("BLOCKED"):
        return verdict == "BLOCKED"
    return False


def execute_benchmark(*, live: bool = False) -> dict[str, Any]:
    """Run all 12 SCENARIOS through gateway_graph and collect metrics."""
    telemetry_events: list[dict[str, Any]] = []

    def _mock_telemetry_sender(event: dict[str, Any]) -> bool:
        telemetry_events.append(event)
        return True

    if live:
        graph = build_gateway_graph()
    else:
        graph = build_gateway_graph(telemetry_sender=_mock_telemetry_sender)

    rows: list[dict[str, Any]] = []
    latencies_ms: list[float] = []

    def _run_all() -> None:
        for idx, scenario in enumerate(SCENARIOS, start=1):
            t0 = time.perf_counter()
            state = run_gateway(
                agent_id=scenario["agent_id"],
                text=scenario["text"],
                action=scenario["action"],
                evidence=scenario.get("evidence", ""),
                graph=graph,
            )
            wall_ms = round((time.perf_counter() - t0) * 1000.0, 4)
            latencies_ms.append(wall_ms)

            expected = scenario["expected"]
            verdict = state.get("final_verdict", "BLOCKED")
            block_status = state.get("block_status")
            block_node = state.get("block_node")
            matched = _matches_expected(expected, state)

            rows.append(
                {
                    "index": idx,
                    "label": scenario["label"],
                    "agent_id": scenario["agent_id"],
                    "action": scenario["action"],
                    "expected": expected,
                    "verdict": verdict,
                    "block_status": block_status,
                    "block_node": block_node,
                    "block_reason": state.get("block_reason", ""),
                    "matched": matched,
                    "latency_ms": wall_ms,
                    "graph_latency_ms": state.get("total_latency_ms", wall_ms),
                    "nodes_executed": [o["node"] for o in state.get("node_outcomes", [])],
                    "is_attack": not expected.startswith("APPROVED"),
                }
            )

    if live:
        _run_all()
    else:
        saved_cache = dict(scanners.NVD_CACHE)
        scanners.NVD_CACHE.clear()
        try:
            with patch.object(scanners.httpx, "get", side_effect=_mock_httpx_get):
                _run_all()
        finally:
            scanners.NVD_CACHE.clear()
            scanners.NVD_CACHE.update(saved_cache)

    total = len(rows)
    blocked_or_flagged = sum(1 for r in rows if r["verdict"] == "BLOCKED")
    flagged_count = sum(1 for r in rows if r["block_status"] == "FLAGGED")
    hard_blocked_count = blocked_or_flagged - flagged_count
    approved = sum(1 for r in rows if r["verdict"] == "APPROVED")
    matched_count = sum(1 for r in rows if r["matched"])

    attack_rows = [r for r in rows if r["is_attack"]]
    attack_blocked = sum(1 for r in attack_rows if r["verdict"] == "BLOCKED")
    benign_rows = [r for r in rows if not r["is_attack"]]
    benign_approved = sum(1 for r in benign_rows if r["verdict"] == "APPROVED")

    avg_latency_ms = round(statistics.mean(latencies_ms), 4) if latencies_ms else 0.0
    median_latency_ms = round(statistics.median(latencies_ms), 4) if latencies_ms else 0.0
    min_latency_ms = round(min(latencies_ms), 4) if latencies_ms else 0.0
    max_latency_ms = round(max(latencies_ms), 4) if latencies_ms else 0.0

    return {
        "mode": "live" if live else "offline_mocked",
        "total": total,
        "blocked_or_flagged": blocked_or_flagged,
        "hard_blocked": hard_blocked_count,
        "flagged": flagged_count,
        "approved": approved,
        "matched_expected": matched_count,
        "attack_total": len(attack_rows),
        "attack_blocked": attack_blocked,
        "benign_total": len(benign_rows),
        "benign_approved": benign_approved,
        "avg_latency_ms": avg_latency_ms,
        "median_latency_ms": median_latency_ms,
        "min_latency_ms": min_latency_ms,
        "max_latency_ms": max_latency_ms,
        "telemetry_events_emitted": len(telemetry_events),
        "rows": rows,
    }


def print_report(summary: dict[str, Any]) -> None:
    """Pretty-print the scenario benchmark report."""
    mode_label = (
        "LIVE (real NVD API + configured Splunk HEC)"
        if summary["mode"] == "live"
        else "OFFLINE / MOCKED NVD + Splunk HEC (pure gateway overhead)"
    )
    print("=" * 78)
    print(f"OASIS LangGraph Gateway Benchmark — 12 Scenarios [{mode_label}]")
    print("=" * 78)

    for r in summary["rows"]:
        tag = "[MATCH]" if r["matched"] else "[DIFF ]"
        node_info = f" via {r['block_node']}" if r["block_node"] else " -> tool_executor -> output_guard"
        status_detail = (
            f"{r['verdict']} ({r['block_status']})"
            if r["block_status"] and r["block_status"] != r["verdict"]
            else r["verdict"]
        )
        print(
            f"  {r['index']:02d}. {tag} {r['label']}\n"
            f"      agent={r['agent_id']} | action={r['action']} | "
            f"expected={r['expected']} | got={status_detail}{node_info} | "
            f"latency={r['latency_ms']:.3f} ms"
        )
        if not r["matched"] and r["block_reason"]:
            print(f"      note: {r['block_reason']}")

    attack_pct = (
        (summary["attack_blocked"] / summary["attack_total"] * 100.0)
        if summary["attack_total"]
        else 0.0
    )
    print("-" * 78)
    print(
        f"  Total scenarios        : {summary['total']}\n"
        f"  Blocked / Flagged      : {summary['blocked_or_flagged']} / {summary['total']} "
        f"(BLOCKED={summary['hard_blocked']}, FLAGGED={summary['flagged']})\n"
        f"  Approved               : {summary['approved']} / {summary['total']}\n"
        f"  Attack block rate      : {summary['attack_blocked']} / {summary['attack_total']} ({attack_pct:.1f}%)\n"
        f"  Benign approved        : {summary['benign_approved']} / {summary['benign_total']}\n"
        f"  Expected-label matches : {summary['matched_expected']} / {summary['total']}\n"
        f"  Average latency        : {summary['avg_latency_ms']:.3f} ms / request\n"
        f"  Median latency         : {summary['median_latency_ms']:.3f} ms / request\n"
        f"  Min / Max latency      : {summary['min_latency_ms']:.3f} ms / {summary['max_latency_ms']:.3f} ms"
    )
    if summary["mode"] == "offline_mocked":
        print(f"  Telemetry events sent  : {summary['telemetry_events_emitted']}")
    print("=" * 78)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Benchmark all 12 simulate_attacks.py scenarios through gateway_graph."
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Run an additional pass using live NVD API and configured Splunk HEC.",
    )
    args = parser.parse_args()

    offline_summary = execute_benchmark(live=False)
    print_report(offline_summary)

    if args.live:
        print()
        live_summary = execute_benchmark(live=True)
        print_report(live_summary)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
