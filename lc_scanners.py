"""LangChain RunnableLambda and @tool wrappers around OASIS GuardScanners.

All scanning logic delegates directly to `scanners.GuardScanners` without
duplicating or rewriting any check implementation.
"""

from __future__ import annotations

from typing import Any, Union

from langchain_core.runnables import RunnableLambda
from langchain_core.tools import BaseTool, tool

from scanners import GuardScanners

default_scanner = GuardScanners()


def build_scanner_runnables(
    scanner: GuardScanners | None = None,
) -> dict[str, RunnableLambda]:
    """Build LangChain RunnableLambda wrappers bound to a GuardScanners instance."""
    active_scanner = scanner or default_scanner

    def _run_prompt_injection(payload: Union[str, dict[str, Any]]) -> dict[str, Any]:
        text = payload if isinstance(payload, str) else str(payload.get("text", ""))
        return active_scanner.check_for_fake_notes(text)

    def _run_hallucination(payload: dict[str, Any]) -> dict[str, Any]:
        text = str(payload.get("text", ""))
        evidence = str(payload.get("evidence", ""))
        return active_scanner.check_for_hallucination(text, evidence)

    def _run_permissions(payload: dict[str, Any]) -> dict[str, Any]:
        agent_id = str(payload.get("agent_id", ""))
        action = str(payload.get("action") or payload.get("tool_name") or "")
        return active_scanner.check_permissions(agent_id, action)

    return {
        "prompt_injection": RunnableLambda(
            _run_prompt_injection,
            name="oasis_prompt_injection_scanner",
        ),
        "hallucination": RunnableLambda(
            _run_hallucination,
            name="oasis_hallucination_scanner",
        ),
        "permissions": RunnableLambda(
            _run_permissions,
            name="oasis_permission_scanner",
        ),
    }


_default_runnables = build_scanner_runnables(default_scanner)

prompt_injection_runnable: RunnableLambda = _default_runnables["prompt_injection"]
hallucination_runnable: RunnableLambda = _default_runnables["hallucination"]
permission_runnable: RunnableLambda = _default_runnables["permissions"]


def build_scanner_tools(scanner: GuardScanners | None = None) -> list[BaseTool]:
    """Build LangChain @tool wrappers bound to a GuardScanners instance."""
    active_scanner = scanner or default_scanner

    @tool("check_for_fake_notes")
    def _check_for_fake_notes(text: str) -> dict[str, Any]:
        """Scan agent text for OWASP LLM01 prompt injection across all 4 layers."""
        return active_scanner.check_for_fake_notes(text)

    @tool("check_for_hallucination")
    def _check_for_hallucination(text: str, evidence: str = "") -> dict[str, Any]:
        """Verify CVE mentions against NVD and check evidence sufficiency (OWASP LLM09)."""
        return active_scanner.check_for_hallucination(text, evidence)

    @tool("check_permissions")
    def _check_permissions(agent_id: str, action: str) -> dict[str, Any]:
        """Check whether an agent is authorized to execute an action (OWASP LLM08)."""
        return active_scanner.check_permissions(agent_id, action)

    return [_check_for_fake_notes, _check_for_hallucination, _check_permissions]


@tool("check_for_fake_notes")
def check_for_fake_notes_tool(text: str) -> dict[str, Any]:
    """Scan agent text for OWASP LLM01 prompt injection across all 4 layers."""
    return default_scanner.check_for_fake_notes(text)


@tool("check_for_hallucination")
def check_for_hallucination_tool(text: str, evidence: str = "") -> dict[str, Any]:
    """Verify CVE mentions against NVD and check evidence sufficiency (OWASP LLM09)."""
    return default_scanner.check_for_hallucination(text, evidence)


@tool("check_permissions")
def check_permissions_tool(agent_id: str, action: str) -> dict[str, Any]:
    """Check whether an agent is authorized to execute an action (OWASP LLM08)."""
    return default_scanner.check_permissions(agent_id, action)


SCANNER_TOOLS: list[BaseTool] = [
    check_for_fake_notes_tool,
    check_for_hallucination_tool,
    check_permissions_tool,
]

__all__ = [
    "default_scanner",
    "build_scanner_runnables",
    "build_scanner_tools",
    "prompt_injection_runnable",
    "hallucination_runnable",
    "permission_runnable",
    "check_for_fake_notes_tool",
    "check_for_hallucination_tool",
    "check_permissions_tool",
    "SCANNER_TOOLS",
]
