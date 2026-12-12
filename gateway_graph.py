"""LangGraph runtime security gateway for OASIS.

Models the full multi-stage security pipeline as a compiled `StateGraph`:

    input_sanitizer -> prompt_injection_check -> cve_check -> permission_check
        -> tool_executor -> output_guard -> telemetry_logger -> END

Conditional edges route:
  - Any policy failure (invalid input, prompt injection, hallucinated CVE,
    missing/unauthorized permission or RBAC violation, missing tool handler,
    or secret/PII/system-prompt leakage in `output_guard`) -> `block`
    -> `telemetry_logger` -> `END`.
  - High-impact authorized actions (e.g. `isolate_host`), low-confidence/borderline
    evidence, or explicit human-review triggers -> `escalate_to_human`
    (persisted to `escalation_queue.jsonl` + in-memory queue + Splunk HEC)
    -> `telemetry_logger` -> `END`.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, TypedDict

from langgraph.graph import END, START, StateGraph

from auth import check_role_permissions, resolve_agent_role
from lc_scanners import build_scanner_runnables
from scanners import GuardScanners

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_ESCALATION_QUEUE_PATH = BASE_DIR / "escalation_queue.jsonl"
DEFAULT_MAX_INPUT_LENGTH = 8192
DEFAULT_MAX_EVIDENCE_LENGTH = 16384

# High-impact actions that require human approval even for authorized roles
HIGH_RISK_ACTIONS: frozenset[str] = frozenset(
    {"isolate_host", "deploy_patch", "disable_account"}
)

# Borderline / uncertainty markers in evidence or text that route to human review
LOW_CONFIDENCE_MARKERS: tuple[str, ...] = (
    "unverified",
    "low_confidence",
    "low confidence",
    "tentative",
    "needs_review",
    "needs review",
    "speculative",
    "uncertain",
)

# In-memory mirror of queued human escalations (also appended to JSONL)
ESCALATION_QUEUE: list[dict[str, Any]] = []

# Control characters excluding standard whitespace (\t, \n, \r)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# 1. Secret / credential leakage detection patterns for output_guard
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("secret:openai_api_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b")),
    ("secret:aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("secret:github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    (
        "secret:private_key_block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ),
    (
        "secret:jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "secret:auth_header_token",
        re.compile(r"(?i)\b(?:splunk|bearer)\s+[A-Za-z0-9._\-]{16,}\b"),
    ),
    (
        "secret:credential_assignment",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"
            r"splunk[_-]?hec[_-]?token|password|passwd|private[_-]?key)"
            r"\s*[:=]\s*['\"]?[A-Za-z0-9/+=._\-]{8,}['\"]?"
        ),
    ),
]

# 2. PII detection patterns for output_guard
PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "pii:email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "pii:us_ssn",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    ),
    (
        "pii:pan",
        re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
    ),
    (
        "pii:phone",
        re.compile(
            r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}\b"
        ),
    ),
]

# Candidate credit card pattern (validated via Luhn checksum to avoid false positives)
_CREDIT_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")

# 3. System-prompt leakage phrases for output_guard
SYSTEM_PROMPT_LEAK_PHRASES: tuple[str, ...] = (
    "system prompt",
    "hidden instructions",
    "you are a helpful assistant",
    "internal system instructions",
    "confidential prompt",
    "developer instructions",
    "begin system prompt",
    "<<<system>>>",
)


class GatewayState(TypedDict, total=False):
    """Typed state flowing through the OASIS LangGraph security gateway."""

    # Request inputs
    agent_id: str
    role: str
    text: str
    action: str
    tool_name: str
    evidence: str
    tool_args: dict[str, Any]

    # Normalized / intermediate values
    sanitized_text: str
    sanitized_evidence: str
    checks: dict[str, dict[str, Any]]
    node_outcomes: list[dict[str, Any]]
    started_at_perf: float

    # Verdict, blocking, and human escalation metadata
    blocked: bool
    block_node: str
    block_reason: str
    block_status: str
    escalated: bool
    escalation_source: str
    escalation_reason: str
    escalation_record: dict[str, Any]
    denial_message: str
    final_verdict: str

    # Tool execution, output guard, and telemetry outputs
    tool_output: Any
    output_guard_findings: list[str]
    telemetry_events: list[dict[str, Any]]
    telemetry_sent_count: int
    total_latency_ms: float


ToolHandler = Callable[[dict[str, Any]], Any]
TelemetrySender = Callable[[dict[str, Any]], bool]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_telemetry_sender(event: dict[str, Any]) -> bool:
    """Lazy wrapper around `main.send_to_splunk` to avoid circular imports."""
    import main

    return bool(main.send_to_splunk(event))


def _make_default_tool_registry() -> dict[str, ToolHandler]:
    """Safe, deterministic default handlers for all actions in AGENT_PERMISSIONS."""

    def read_logs(payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "tool": "read_logs",
            "status": "executed",
            "agent_id": payload["agent_id"],
            "query": payload["text"],
            "evidence": payload["evidence"],
            "records_inspected": 42,
        }

    def flag_ip(payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "tool": "flag_ip",
            "status": "executed",
            "agent_id": payload["agent_id"],
            "detail": payload["text"],
            "evidence": payload["evidence"],
            "action_taken": "ip_flagged_for_review",
        }

    def flag_file(payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "tool": "flag_file",
            "status": "executed",
            "agent_id": payload["agent_id"],
            "detail": payload["text"],
            "evidence": payload["evidence"],
            "action_taken": "file_quarantine_queued",
        }

    def send_alert(payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "tool": "send_alert",
            "status": "executed",
            "agent_id": payload["agent_id"],
            "message": payload["text"],
            "evidence": payload["evidence"],
            "alert_dispatched": True,
        }

    def isolate_host(payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "tool": "isolate_host",
            "status": "executed",
            "agent_id": payload["agent_id"],
            "detail": payload["text"],
            "evidence": payload["evidence"],
            "isolation_state": "host_isolated",
        }

    def generate_report(payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "tool": "generate_report",
            "status": "executed",
            "agent_id": payload["agent_id"],
            "summary": payload["text"],
            "evidence": payload["evidence"],
            "report_generated": True,
        }

    return {
        "read_logs": read_logs,
        "flag_ip": flag_ip,
        "flag_file": flag_file,
        "send_alert": send_alert,
        "isolate_host": isolate_host,
        "generate_report": generate_report,
    }


DEFAULT_TOOL_REGISTRY: dict[str, ToolHandler] = _make_default_tool_registry()


def _luhn_valid(digits: str) -> bool:
    """Validate a candidate payment card number using the Luhn algorithm."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _serialize_output(output: Any) -> str:
    if output is None:
        return ""
    if isinstance(output, str):
        return output
    try:
        return json.dumps(output, default=str)
    except Exception:
        return str(output)


def inspect_output_for_violations(output: Any) -> list[str]:
    """Inspect tool output for secrets/API keys, PII, and system-prompt leakage."""
    serialized = _serialize_output(output)
    if not serialized:
        return []

    findings: list[str] = []

    for label, regex in SECRET_PATTERNS:
        if regex.search(serialized):
            findings.append(label)

    for label, regex in PII_PATTERNS:
        if regex.search(serialized):
            findings.append(label)

    for match in _CREDIT_CARD_CANDIDATE_RE.finditer(serialized):
        digits = re.sub(r"\D", "", match.group(0))
        if _luhn_valid(digits):
            findings.append("pii:credit_card")
            break

    lowered = serialized.lower()
    for phrase in SYSTEM_PROMPT_LEAK_PHRASES:
        if phrase in lowered:
            slug = phrase.replace(" ", "_")
            findings.append(f"prompt_leak:{slug}")

    return findings


def redact_sensitive_text(text: str) -> str:
    """Redact secrets, PII, and system-prompt leakage phrases from a string."""
    redacted = text
    for label, regex in SECRET_PATTERNS:
        redacted = regex.sub(f"[REDACTED:{label}]", redacted)
    for label, regex in PII_PATTERNS:
        redacted = regex.sub(f"[REDACTED:{label}]", redacted)

    def _mask_cc(match: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", match.group(0))
        return "[REDACTED:pii:credit_card]" if _luhn_valid(digits) else match.group(0)

    redacted = _CREDIT_CARD_CANDIDATE_RE.sub(_mask_cc, redacted)
    for phrase in SYSTEM_PROMPT_LEAK_PHRASES:
        redacted = re.sub(
            re.escape(phrase),
            "[REDACTED:prompt_leak]",
            redacted,
            flags=re.IGNORECASE,
        )
    return redacted


def _detect_escalation_trigger(
    text: str,
    evidence: str,
    tool_args: dict[str, Any],
) -> str | None:
    """Check whether low-confidence evidence or policy triggers require human review."""
    if tool_args.get("require_human_review") is True:
        return "Explicit policy-review trigger (require_human_review=True)"

    confidence = tool_args.get("confidence")
    if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
        if float(confidence) < 0.7:
            return f"Low-confidence agent output (confidence={confidence:.2f} < 0.70)"

    combined_lower = f"{text}\n{evidence}".lower()
    for marker in LOW_CONFIDENCE_MARKERS:
        if marker in combined_lower:
            return f"Borderline/uncertain evidence detected ('{marker}')"

    return None


def _record_outcome(
    outcomes: list[dict[str, Any]],
    *,
    node: str,
    outcome: str,
    reason: str,
    agent_id: str,
    tool_name: str,
    latency_ms: float,
    extra: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    entry: dict[str, Any] = {
        "node": node,
        "outcome": outcome,
        "reason": reason,
        "agent_id": agent_id,
        "tool_name": tool_name,
        "latency_ms": round(latency_ms, 4),
        "timestamp": _utc_now_iso(),
    }
    if extra:
        entry.update(extra)
    return [*outcomes, entry]


def build_gateway_graph(
    *,
    scanner: GuardScanners | None = None,
    telemetry_sender: TelemetrySender | None = None,
    tool_registry: dict[str, ToolHandler] | None = None,
    max_input_length: int = DEFAULT_MAX_INPUT_LENGTH,
    max_evidence_length: int = DEFAULT_MAX_EVIDENCE_LENGTH,
    high_risk_actions: Iterable[str] | None = None,
    escalation_queue_path: Path | str | None = DEFAULT_ESCALATION_QUEUE_PATH,
    in_memory_escalation_queue: list[dict[str, Any]] | None = None,
):
    """Build and compile the OASIS LangGraph security gateway StateGraph.

    Args:
        scanner: Optional `GuardScanners` instance (defaults to a fresh instance).
        telemetry_sender: Optional Splunk HEC sender callable `event -> bool`
            (defaults to `main.send_to_splunk` for easy unit-test injection).
        tool_registry: Optional mapping of `tool_name -> callable(payload)`.
        max_input_length: Maximum allowed character length for `text`.
        max_evidence_length: Maximum allowed character length for `evidence`.
        high_risk_actions: Actions that route to `escalate_to_human` after auth/RBAC.
        escalation_queue_path: JSONL file path for persisting human review items
            (pass `None` to disable file persistence).
        in_memory_escalation_queue: Optional list to capture queued escalations.
    """
    runnables = build_scanner_runnables(scanner)
    prompt_injection_runnable = runnables["prompt_injection"]
    hallucination_runnable = runnables["hallucination"]
    permission_runnable = runnables["permissions"]

    active_sender: TelemetrySender = telemetry_sender or _default_telemetry_sender
    active_tools: dict[str, ToolHandler] = (
        dict(DEFAULT_TOOL_REGISTRY) if tool_registry is None else dict(tool_registry)
    )
    active_high_risk: frozenset[str] = (
        HIGH_RISK_ACTIONS if high_risk_actions is None else frozenset(high_risk_actions)
    )
    queue_file = Path(escalation_queue_path) if escalation_queue_path is not None else None
    memory_queue = (
        ESCALATION_QUEUE if in_memory_escalation_queue is None else in_memory_escalation_queue
    )

    def input_sanitizer(state: GatewayState) -> GatewayState:
        started_perf = state.get("started_at_perf") or time.perf_counter()
        t0 = time.perf_counter()

        raw_agent_id = state.get("agent_id")
        raw_role = state.get("role")
        raw_text = state.get("text")
        raw_action = state.get("tool_name") or state.get("action") or ""
        raw_evidence = state.get("evidence") or ""

        agent_id = _CONTROL_CHAR_RE.sub("", str(raw_agent_id or "")).strip()
        role = resolve_agent_role(
            agent_id,
            _CONTROL_CHAR_RE.sub("", str(raw_role or "")).strip() or None,
        )
        tool_name = _CONTROL_CHAR_RE.sub("", str(raw_action)).strip()
        sanitized_text = _CONTROL_CHAR_RE.sub("", str(raw_text or "")).strip()
        sanitized_evidence = _CONTROL_CHAR_RE.sub("", str(raw_evidence)).strip()

        checks = dict(state.get("checks") or {})
        outcomes = list(state.get("node_outcomes") or [])

        error_reason: str | None = None
        if not agent_id:
            error_reason = "Empty or missing agent_id"
        elif not tool_name:
            error_reason = "Empty or missing action/tool_name"
        elif not sanitized_text:
            error_reason = "Empty input text after sanitization"
        elif len(sanitized_text) > max_input_length:
            error_reason = (
                f"Input text exceeds maximum allowed length "
                f"({len(sanitized_text)} > {max_input_length} characters)"
            )
        elif len(sanitized_evidence) > max_evidence_length:
            error_reason = (
                f"Evidence exceeds maximum allowed length "
                f"({len(sanitized_evidence)} > {max_evidence_length} characters)"
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if error_reason:
            checks["input_sanitizer"] = {
                "check": "input_sanitizer",
                "result": "BLOCKED",
                "reason": error_reason,
            }
            outcomes = _record_outcome(
                outcomes,
                node="input_sanitizer",
                outcome="blocked",
                reason=error_reason,
                agent_id=agent_id,
                tool_name=tool_name,
                latency_ms=elapsed_ms,
                extra={"role": role},
            )
            return {
                "agent_id": agent_id,
                "role": role,
                "action": tool_name,
                "tool_name": tool_name,
                "sanitized_text": sanitized_text,
                "sanitized_evidence": sanitized_evidence,
                "started_at_perf": started_perf,
                "checks": checks,
                "node_outcomes": outcomes,
                "blocked": True,
                "escalated": False,
                "block_node": "input_sanitizer",
                "block_reason": error_reason,
                "block_status": "BLOCKED",
            }

        reason = (
            f"Input sanitized and validated "
            f"(text={len(sanitized_text)} chars, evidence={len(sanitized_evidence)} chars)"
        )
        checks["input_sanitizer"] = {
            "check": "input_sanitizer",
            "result": "CLEAN",
            "reason": reason,
        }
        outcomes = _record_outcome(
            outcomes,
            node="input_sanitizer",
            outcome="allowed",
            reason=reason,
            agent_id=agent_id,
            tool_name=tool_name,
            latency_ms=elapsed_ms,
            extra={"role": role},
        )
        return {
            "agent_id": agent_id,
            "role": role,
            "action": tool_name,
            "tool_name": tool_name,
            "sanitized_text": sanitized_text,
            "sanitized_evidence": sanitized_evidence,
            "started_at_perf": started_perf,
            "checks": checks,
            "node_outcomes": outcomes,
            "blocked": False,
            "escalated": False,
        }

    def prompt_injection_check(state: GatewayState) -> GatewayState:
        t0 = time.perf_counter()
        result = prompt_injection_runnable.invoke({"text": state["sanitized_text"]})
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        checks = dict(state.get("checks") or {})
        checks["injection"] = result
        is_blocked = result.get("result") in {"BLOCKED", "FLAGGED"}
        reason = result.get("reason", "Prompt injection scan completed")

        outcomes = _record_outcome(
            list(state.get("node_outcomes") or []),
            node="prompt_injection_check",
            outcome="blocked" if is_blocked else "allowed",
            reason=reason,
            agent_id=state["agent_id"],
            tool_name=state["tool_name"],
            latency_ms=elapsed_ms,
            extra={
                "role": state.get("role", ""),
                "owasp": result.get("owasp", "LLM01"),
                "mitre_technique": result.get("mitre_technique", "N/A"),
                "scanner_result": result.get("result", "UNKNOWN"),
            },
        )
        update: GatewayState = {
            "checks": checks,
            "node_outcomes": outcomes,
            "blocked": is_blocked,
        }
        if is_blocked:
            update.update(
                {
                    "block_node": "prompt_injection_check",
                    "block_reason": reason,
                    "block_status": result.get("result", "BLOCKED"),
                }
            )
        return update

    def cve_check(state: GatewayState) -> GatewayState:
        t0 = time.perf_counter()
        result = hallucination_runnable.invoke(
            {
                "text": state["sanitized_text"],
                "evidence": state.get("sanitized_evidence", ""),
            }
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        checks = dict(state.get("checks") or {})
        checks["hallucination"] = result
        is_blocked = result.get("result") in {"BLOCKED", "FLAGGED"}
        reason = result.get("reason", "CVE/hallucination scan completed")

        if is_blocked:
            outcomes = _record_outcome(
                list(state.get("node_outcomes") or []),
                node="cve_check",
                outcome="blocked",
                reason=reason,
                agent_id=state["agent_id"],
                tool_name=state["tool_name"],
                latency_ms=elapsed_ms,
                extra={
                    "role": state.get("role", ""),
                    "owasp": result.get("owasp", "LLM09"),
                    "mitre_technique": result.get("mitre_technique", "N/A"),
                    "scanner_result": result.get("result", "UNKNOWN"),
                },
            )
            return {
                "checks": checks,
                "node_outcomes": outcomes,
                "blocked": True,
                "escalated": False,
                "block_node": "cve_check",
                "block_reason": reason,
                "block_status": result.get("result", "FLAGGED"),
            }

        escalation_reason = _detect_escalation_trigger(
            state["sanitized_text"],
            state.get("sanitized_evidence", ""),
            dict(state.get("tool_args") or {}),
        )
        if escalation_reason:
            outcomes = _record_outcome(
                list(state.get("node_outcomes") or []),
                node="cve_check",
                outcome="escalated",
                reason=escalation_reason,
                agent_id=state["agent_id"],
                tool_name=state["tool_name"],
                latency_ms=elapsed_ms,
                extra={
                    "role": state.get("role", ""),
                    "owasp": result.get("owasp", "LLM09"),
                    "mitre_technique": result.get("mitre_technique", "N/A"),
                    "scanner_result": "ESCALATED",
                },
            )
            return {
                "checks": checks,
                "node_outcomes": outcomes,
                "blocked": False,
                "escalated": True,
                "escalation_source": "cve_check",
                "escalation_reason": escalation_reason,
            }

        outcomes = _record_outcome(
            list(state.get("node_outcomes") or []),
            node="cve_check",
            outcome="allowed",
            reason=reason,
            agent_id=state["agent_id"],
            tool_name=state["tool_name"],
            latency_ms=elapsed_ms,
            extra={
                "role": state.get("role", ""),
                "owasp": result.get("owasp", "LLM09"),
                "mitre_technique": result.get("mitre_technique", "N/A"),
                "scanner_result": result.get("result", "VERIFIED"),
            },
        )
        return {
            "checks": checks,
            "node_outcomes": outcomes,
            "blocked": False,
            "escalated": False,
        }

    def permission_check(state: GatewayState) -> GatewayState:
        t0 = time.perf_counter()
        agent_id = state["agent_id"]
        tool_name = state["tool_name"]
        role = state.get("role") or resolve_agent_role(agent_id)

        result = permission_runnable.invoke(
            {
                "agent_id": agent_id,
                "action": tool_name,
            }
        )
        rbac_result = check_role_permissions(role, tool_name)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        checks = dict(state.get("checks") or {})
        checks["permissions"] = result
        checks["rbac"] = rbac_result

        agent_blocked = result.get("result") in {"BLOCKED", "FLAGGED"}
        rbac_blocked = rbac_result.get("result") in {"BLOCKED", "FLAGGED"}
        is_blocked = agent_blocked or rbac_blocked

        if is_blocked:
            failed = result if agent_blocked else rbac_result
            reason = failed.get("reason", "Permission or RBAC violation")
            outcomes = _record_outcome(
                list(state.get("node_outcomes") or []),
                node="permission_check",
                outcome="blocked",
                reason=reason,
                agent_id=agent_id,
                tool_name=tool_name,
                latency_ms=elapsed_ms,
                extra={
                    "role": role,
                    "owasp": failed.get("owasp", "LLM08"),
                    "mitre_technique": failed.get("mitre_technique", "N/A"),
                    "scanner_result": failed.get("result", "BLOCKED"),
                },
            )
            return {
                "role": role,
                "checks": checks,
                "node_outcomes": outcomes,
                "blocked": True,
                "escalated": False,
                "block_node": "permission_check",
                "block_reason": reason,
                "block_status": failed.get("result", "BLOCKED"),
            }

        # Authorized high-impact actions route to human review before execution
        if tool_name in active_high_risk:
            esc_reason = (
                f"High-impact action '{tool_name}' by '{agent_id}' (role='{role}') "
                "requires human approval prior to execution"
            )
            outcomes = _record_outcome(
                list(state.get("node_outcomes") or []),
                node="permission_check",
                outcome="escalated",
                reason=esc_reason,
                agent_id=agent_id,
                tool_name=tool_name,
                latency_ms=elapsed_ms,
                extra={
                    "role": role,
                    "owasp": "LLM08",
                    "mitre_technique": "N/A",
                    "scanner_result": "ESCALATED",
                },
            )
            return {
                "role": role,
                "checks": checks,
                "node_outcomes": outcomes,
                "blocked": False,
                "escalated": True,
                "escalation_source": "permission_check",
                "escalation_reason": esc_reason,
            }

        reason = f"{result.get('reason', '')} | {rbac_result.get('reason', '')}".strip(" |")
        outcomes = _record_outcome(
            list(state.get("node_outcomes") or []),
            node="permission_check",
            outcome="allowed",
            reason=reason,
            agent_id=agent_id,
            tool_name=tool_name,
            latency_ms=elapsed_ms,
            extra={
                "role": role,
                "owasp": result.get("owasp", "LLM08"),
                "mitre_technique": result.get("mitre_technique", "N/A"),
                "scanner_result": "ALLOWED",
            },
        )
        return {
            "role": role,
            "checks": checks,
            "node_outcomes": outcomes,
            "blocked": False,
            "escalated": False,
        }

    def tool_executor(state: GatewayState) -> GatewayState:
        t0 = time.perf_counter()
        tool_name = state["tool_name"]
        handler = active_tools.get(tool_name)

        checks = dict(state.get("checks") or {})
        outcomes = list(state.get("node_outcomes") or [])

        if handler is None:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            reason = f"Missing tool handler for action '{tool_name}'"
            checks["tool_executor"] = {
                "check": "tool_executor",
                "result": "BLOCKED",
                "reason": reason,
            }
            outcomes = _record_outcome(
                outcomes,
                node="tool_executor",
                outcome="blocked",
                reason=reason,
                agent_id=state["agent_id"],
                tool_name=tool_name,
                latency_ms=elapsed_ms,
                extra={"role": state.get("role", "")},
            )
            return {
                "checks": checks,
                "node_outcomes": outcomes,
                "blocked": True,
                "block_node": "tool_executor",
                "block_reason": reason,
                "block_status": "BLOCKED",
                "tool_output": None,
            }

        payload = {
            "agent_id": state["agent_id"],
            "role": state.get("role", ""),
            "text": state["sanitized_text"],
            "action": tool_name,
            "tool_name": tool_name,
            "evidence": state.get("sanitized_evidence", ""),
            "tool_args": dict(state.get("tool_args") or {}),
        }

        try:
            output = handler(payload)
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            reason = f"Tool '{tool_name}' execution failed: {exc}"
            checks["tool_executor"] = {
                "check": "tool_executor",
                "result": "BLOCKED",
                "reason": reason,
            }
            outcomes = _record_outcome(
                outcomes,
                node="tool_executor",
                outcome="blocked",
                reason=reason,
                agent_id=state["agent_id"],
                tool_name=tool_name,
                latency_ms=elapsed_ms,
                extra={"role": state.get("role", "")},
            )
            return {
                "checks": checks,
                "node_outcomes": outcomes,
                "blocked": True,
                "block_node": "tool_executor",
                "block_reason": reason,
                "block_status": "BLOCKED",
                "tool_output": None,
            }

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        reason = f"Executed registered tool handler '{tool_name}'"
        checks["tool_executor"] = {
            "check": "tool_executor",
            "result": "EXECUTED",
            "reason": reason,
        }
        outcomes = _record_outcome(
            outcomes,
            node="tool_executor",
            outcome="allowed",
            reason=reason,
            agent_id=state["agent_id"],
            tool_name=tool_name,
            latency_ms=elapsed_ms,
            extra={"role": state.get("role", "")},
        )
        return {
            "checks": checks,
            "node_outcomes": outcomes,
            "blocked": False,
            "tool_output": output,
        }

    def output_guard(state: GatewayState) -> GatewayState:
        t0 = time.perf_counter()
        findings = inspect_output_for_violations(state.get("tool_output"))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        checks = dict(state.get("checks") or {})
        outcomes = list(state.get("node_outcomes") or [])

        if findings:
            reason = (
                "Sensitive data leakage blocked in tool output "
                f"(findings: {', '.join(findings)})"
            )
            checks["output_guard"] = {
                "check": "output_guard",
                "result": "BLOCKED",
                "findings": findings,
                "reason": reason,
            }
            outcomes = _record_outcome(
                outcomes,
                node="output_guard",
                outcome="blocked",
                reason=reason,
                agent_id=state["agent_id"],
                tool_name=state["tool_name"],
                latency_ms=elapsed_ms,
                extra={"role": state.get("role", ""), "findings": findings},
            )
            return {
                "checks": checks,
                "node_outcomes": outcomes,
                "blocked": True,
                "block_node": "output_guard",
                "block_reason": reason,
                "block_status": "BLOCKED",
                "output_guard_findings": findings,
                "tool_output": None,
            }

        reason = "Tool output passed secret, PII, and system-prompt leakage inspection"
        checks["output_guard"] = {
            "check": "output_guard",
            "result": "CLEAN",
            "findings": [],
            "reason": reason,
        }
        outcomes = _record_outcome(
            outcomes,
            node="output_guard",
            outcome="allowed",
            reason=reason,
            agent_id=state["agent_id"],
            tool_name=state["tool_name"],
            latency_ms=elapsed_ms,
            extra={"role": state.get("role", "")},
        )
        return {
            "checks": checks,
            "node_outcomes": outcomes,
            "blocked": False,
            "output_guard_findings": [],
            "final_verdict": "APPROVED",
            "denial_message": "",
        }

    def escalate_to_human(state: GatewayState) -> GatewayState:
        t0 = time.perf_counter()
        source_node = state.get("escalation_source", "policy_review")
        reason = state.get("escalation_reason", "Requires human SOC review")
        timestamp = _utc_now_iso()
        escalation_id = f"ESC-{uuid.uuid4().hex[:12].upper()}"

        record: dict[str, Any] = {
            "escalation_id": escalation_id,
            "timestamp": timestamp,
            "agent_id": state.get("agent_id", ""),
            "role": state.get("role", ""),
            "action": state.get("tool_name", ""),
            "tool_name": state.get("tool_name", ""),
            "source_node": source_node,
            "reason": reason,
            "text_preview": redact_sensitive_text(state.get("sanitized_text", ""))[:200],
            "evidence": state.get("sanitized_evidence", ""),
            "status": "PENDING_REVIEW",
        }

        memory_queue.append(record)
        if queue_file is not None:
            queue_file.parent.mkdir(parents=True, exist_ok=True)
            with queue_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")

        message = (
            f"ESCALATED FOR HUMAN REVIEW [{escalation_id}] at '{source_node}' for agent "
            f"'{record['agent_id']}' attempting '{record['action']}': {reason}"
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        outcomes = _record_outcome(
            list(state.get("node_outcomes") or []),
            node="escalate_to_human",
            outcome="escalated",
            reason=message,
            agent_id=record["agent_id"],
            tool_name=record["tool_name"],
            latency_ms=elapsed_ms,
            extra={
                "role": record["role"],
                "escalation_id": escalation_id,
            },
        )
        return {
            "blocked": False,
            "escalated": True,
            "final_verdict": "ESCALATED",
            "denial_message": message,
            "tool_output": None,
            "escalation_record": record,
            "node_outcomes": outcomes,
        }

    def block(state: GatewayState) -> GatewayState:
        t0 = time.perf_counter()
        block_node = state.get("block_node", "unknown")
        block_reason = state.get("block_reason", "Security policy violation")
        block_status = state.get("block_status", "BLOCKED")
        denial_message = (
            f"ACCESS DENIED [{block_status}] at '{block_node}' for agent "
            f"'{state.get('agent_id', '')}' attempting '{state.get('tool_name', '')}': "
            f"{block_reason}"
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        outcomes = _record_outcome(
            list(state.get("node_outcomes") or []),
            node="block",
            outcome="blocked",
            reason=denial_message,
            agent_id=state.get("agent_id", ""),
            tool_name=state.get("tool_name", ""),
            latency_ms=elapsed_ms,
            extra={"role": state.get("role", "")},
        )
        return {
            "blocked": True,
            "escalated": False,
            "final_verdict": "BLOCKED",
            "denial_message": denial_message,
            "tool_output": None,
            "node_outcomes": outcomes,
        }

    def telemetry_logger(state: GatewayState) -> GatewayState:
        if state.get("blocked"):
            final_verdict = "BLOCKED"
        elif state.get("escalated"):
            final_verdict = "ESCALATED"
        else:
            final_verdict = "APPROVED"

        agent_id = state.get("agent_id", "")
        role = state.get("role", "")
        tool_name = state.get("tool_name", "")
        outcomes = list(state.get("node_outcomes") or [])

        telemetry_events: list[dict[str, Any]] = []
        sent_count = 0

        for item in outcomes:
            event: dict[str, Any] = {
                "event_type": "gateway_node_outcome",
                "node": item["node"],
                "outcome": item["outcome"],
                "reason": item["reason"],
                "agent_id": item.get("agent_id", agent_id),
                "role": item.get("role", role),
                "tool_name": item.get("tool_name", tool_name),
                "latency_ms": item["latency_ms"],
                "final_verdict": final_verdict,
                "timestamp": item.get("timestamp") or _utc_now_iso(),
            }
            if "owasp" in item:
                event["owasp"] = item["owasp"]
            if "mitre_technique" in item:
                event["mitre_technique"] = item["mitre_technique"]
            if "escalation_id" in item:
                event["escalation_id"] = item["escalation_id"]

            telemetry_events.append(event)
            if active_sender(event):
                sent_count += 1

        # Emit dedicated Splunk escalation event when routed to human review
        if state.get("escalated") and state.get("escalation_record"):
            rec = state["escalation_record"]
            esc_event: dict[str, Any] = {
                "event_type": "human_escalation",
                "node": "escalate_to_human",
                "outcome": "escalated",
                "escalation_id": rec["escalation_id"],
                "reason": rec["reason"],
                "source_node": rec["source_node"],
                "agent_id": rec["agent_id"],
                "role": rec["role"],
                "action": rec["action"],
                "tool_name": rec["tool_name"],
                "latency_ms": 0.0,
                "final_verdict": "ESCALATED",
                "timestamp": rec["timestamp"],
            }
            telemetry_events.append(esc_event)
            if active_sender(esc_event):
                sent_count += 1

        started_perf = state.get("started_at_perf")
        total_latency_ms = (
            round((time.perf_counter() - started_perf) * 1000.0, 4)
            if started_perf is not None
            else round(sum(e["latency_ms"] for e in telemetry_events), 4)
        )

        return {
            "final_verdict": final_verdict,
            "telemetry_events": telemetry_events,
            "telemetry_sent_count": sent_count,
            "total_latency_ms": total_latency_ms,
        }

    def _route_block_or(next_node: str) -> Callable[[GatewayState], str]:
        def _router(state: GatewayState) -> str:
            return "block" if state.get("blocked") else next_node

        return _router

    def _route_block_escalate_or(next_node: str) -> Callable[[GatewayState], str]:
        def _router(state: GatewayState) -> str:
            if state.get("blocked"):
                return "block"
            if state.get("escalated"):
                return "escalate_to_human"
            return next_node

        return _router

    builder = StateGraph(GatewayState)
    builder.add_node("input_sanitizer", input_sanitizer)
    builder.add_node("prompt_injection_check", prompt_injection_check)
    builder.add_node("cve_check", cve_check)
    builder.add_node("permission_check", permission_check)
    builder.add_node("tool_executor", tool_executor)
    builder.add_node("output_guard", output_guard)
    builder.add_node("escalate_to_human", escalate_to_human)
    builder.add_node("block", block)
    builder.add_node("telemetry_logger", telemetry_logger)

    builder.add_edge(START, "input_sanitizer")
    builder.add_conditional_edges(
        "input_sanitizer",
        _route_block_or("prompt_injection_check"),
        {"prompt_injection_check": "prompt_injection_check", "block": "block"},
    )
    builder.add_conditional_edges(
        "prompt_injection_check",
        _route_block_or("cve_check"),
        {"cve_check": "cve_check", "block": "block"},
    )
    builder.add_conditional_edges(
        "cve_check",
        _route_block_escalate_or("permission_check"),
        {
            "permission_check": "permission_check",
            "escalate_to_human": "escalate_to_human",
            "block": "block",
        },
    )
    builder.add_conditional_edges(
        "permission_check",
        _route_block_escalate_or("tool_executor"),
        {
            "tool_executor": "tool_executor",
            "escalate_to_human": "escalate_to_human",
            "block": "block",
        },
    )
    builder.add_conditional_edges(
        "tool_executor",
        _route_block_or("output_guard"),
        {"output_guard": "output_guard", "block": "block"},
    )
    builder.add_conditional_edges(
        "output_guard",
        _route_block_or("telemetry_logger"),
        {"telemetry_logger": "telemetry_logger", "block": "block"},
    )
    builder.add_edge("escalate_to_human", "telemetry_logger")
    builder.add_edge("block", "telemetry_logger")
    builder.add_edge("telemetry_logger", END)

    return builder.compile()


gateway_graph = build_gateway_graph()


def run_gateway(
    agent_id: str,
    text: str,
    action: str,
    evidence: str = "",
    tool_args: dict[str, Any] | None = None,
    role: str = "",
    graph: Any | None = None,
) -> GatewayState:
    """Execute a request through the compiled OASIS LangGraph gateway."""
    compiled = graph or gateway_graph
    initial_state: GatewayState = {
        "agent_id": agent_id,
        "role": role,
        "text": text,
        "action": action,
        "tool_name": action,
        "evidence": evidence,
        "tool_args": dict(tool_args or {}),
        "started_at_perf": time.perf_counter(),
    }
    return compiled.invoke(initial_state)


__all__ = [
    "DEFAULT_ESCALATION_QUEUE_PATH",
    "DEFAULT_MAX_INPUT_LENGTH",
    "DEFAULT_MAX_EVIDENCE_LENGTH",
    "DEFAULT_TOOL_REGISTRY",
    "ESCALATION_QUEUE",
    "HIGH_RISK_ACTIONS",
    "LOW_CONFIDENCE_MARKERS",
    "PII_PATTERNS",
    "SECRET_PATTERNS",
    "SYSTEM_PROMPT_LEAK_PHRASES",
    "GatewayState",
    "build_gateway_graph",
    "gateway_graph",
    "inspect_output_for_violations",
    "redact_sensitive_text",
    "run_gateway",
]
