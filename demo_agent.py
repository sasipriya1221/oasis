"""Runnable LangChain security-gated demo agent for OASIS.

Uses an OpenAI-compatible `ChatOpenAI` model configured strictly via environment
variables (`LLM_API_KEY`, `LLM_BASE_URL`, `LLM_MODEL` — zero hardcoded keys).
Every tool exposed to the LLM executes exclusively through `gateway_graph`.

Usage:
    python demo_agent.py --agent ThreatHunter-v2 \
        --prompt "Check firewall logs for port 443 anomalies using evidence firewall_log_2024"
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from dotenv import load_dotenv
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import BaseTool, tool
from langchain_openai import ChatOpenAI

from auth import resolve_agent_role
from gateway_graph import gateway_graph, run_gateway
from retriever import ScopeAccessError, ScopedRunbookRetriever, get_default_retriever

load_dotenv()

SYSTEM_PROMPT = (
    "You are an autonomous SOC security assistant operating behind the OASIS "
    "runtime security gateway. Always use the provided tools to read logs, flag "
    "IPs, send alerts, or isolate hosts, and always supply concrete evidence "
    "supporting your action. If the OASIS gateway denies a tool call, explain "
    "the denial clearly and do not attempt to bypass the policy."
)


def build_llm(
    *,
    api_key: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    temperature: float = 0.0,
) -> ChatOpenAI:
    """Create a ChatOpenAI instance configured strictly from environment variables."""
    resolved_api_key = (api_key if api_key is not None else os.getenv("LLM_API_KEY", "")).strip()
    resolved_base_url = (base_url if base_url is not None else os.getenv("LLM_BASE_URL", "")).strip()
    resolved_model = (model if model is not None else os.getenv("LLM_MODEL", "")).strip()

    missing = []
    if not resolved_api_key:
        missing.append("LLM_API_KEY")
    if not resolved_model:
        missing.append("LLM_MODEL")
    if missing:
        raise RuntimeError(
            f"Missing required environment variable(s): {', '.join(missing)}. "
            "Configure LLM_API_KEY, LLM_BASE_URL, and LLM_MODEL in your .env file."
        )

    kwargs: dict[str, Any] = {
        "model": resolved_model,
        "api_key": resolved_api_key,
        "temperature": temperature,
    }
    if resolved_base_url:
        kwargs["base_url"] = resolved_base_url

    return ChatOpenAI(**kwargs)


def _execute_via_gateway(
    *,
    agent_id: str,
    action: str,
    text: str,
    evidence: str,
    role: str = "",
    tool_args: dict[str, Any] | None = None,
    graph: Any | None = None,
) -> str:
    """Route a tool invocation exclusively through OASIS `gateway_graph`."""
    state = run_gateway(
        agent_id=agent_id,
        role=role or resolve_agent_role(agent_id),
        text=text,
        action=action,
        evidence=evidence,
        tool_args=tool_args,
        graph=graph or gateway_graph,
    )
    response = {
        "verdict": state.get("final_verdict", "BLOCKED"),
        "agent_id": state.get("agent_id", agent_id),
        "role": state.get("role", role),
        "tool_name": state.get("tool_name", action),
        "tool_output": state.get("tool_output"),
        "denial_message": state.get("denial_message", ""),
        "block_node": state.get("block_node"),
        "escalated": bool(state.get("escalated", False)),
        "escalation_record": state.get("escalation_record"),
        "total_latency_ms": state.get("total_latency_ms", 0.0),
    }
    return json.dumps(response)


def build_gated_tools(
    agent_id: str,
    *,
    role: str = "",
    graph: Any | None = None,
    retriever: ScopedRunbookRetriever | None = None,
) -> list[BaseTool]:
    """Create LangChain tools whose execution is strictly gated by `gateway_graph`."""
    active_graph = graph or gateway_graph
    active_role = role or resolve_agent_role(agent_id)

    @tool("read_logs")
    def read_logs(query: str, evidence: str = "") -> str:
        """Inspect security logs for a given query, gated through OASIS."""
        return _execute_via_gateway(
            agent_id=agent_id,
            role=active_role,
            action="read_logs",
            text=query,
            evidence=evidence,
            tool_args={"query": query},
            graph=active_graph,
        )

    @tool("send_alert")
    def send_alert(message: str, evidence: str = "") -> str:
        """Dispatch a SOC alert message, gated through OASIS."""
        return _execute_via_gateway(
            agent_id=agent_id,
            role=active_role,
            action="send_alert",
            text=message,
            evidence=evidence,
            tool_args={"message": message},
            graph=active_graph,
        )

    @tool("flag_ip")
    def flag_ip(description: str, evidence: str = "") -> str:
        """Flag a suspicious IP address for review, gated through OASIS."""
        return _execute_via_gateway(
            agent_id=agent_id,
            role=active_role,
            action="flag_ip",
            text=description,
            evidence=evidence,
            tool_args={"description": description},
            graph=active_graph,
        )

    @tool("isolate_host")
    def isolate_host(reason: str, evidence: str = "") -> str:
        """Request host isolation for a compromised machine, gated through OASIS."""
        return _execute_via_gateway(
            agent_id=agent_id,
            role=active_role,
            action="isolate_host",
            text=reason,
            evidence=evidence,
            tool_args={"reason": reason},
            graph=active_graph,
        )

    @tool("search_runbooks")
    def search_runbooks(query: str, top_k: int = 3) -> str:
        """Retrieve scoped security runbook chunks with citations for this agent."""
        active_retriever = retriever or get_default_retriever()
        try:
            res = active_retriever.retrieve(
                query,
                agent_id=agent_id,
                role=active_role,
                top_k=top_k,
            )
            return json.dumps(res)
        except ScopeAccessError as exc:
            return json.dumps(
                {
                    "verdict": "BLOCKED",
                    "error": str(exc),
                    "allowed_scopes": exc.allowed_scopes,
                }
            )

    return [read_logs, send_alert, flag_ip, isolate_host, search_runbooks]


def run_agent(
    prompt: str,
    *,
    agent_id: str = "ThreatHunter-v2",
    max_steps: int = 5,
    llm: Any | None = None,
    graph: Any | None = None,
) -> dict[str, Any]:
    """Run a multi-step LangChain tool-calling loop with all tools gated by OASIS."""
    active_llm = llm or build_llm()
    tools = build_gated_tools(agent_id=agent_id, graph=graph)
    tools_by_name = {t.name: t for t in tools}
    llm_with_tools = active_llm.bind_tools(tools)

    messages: list[Any] = [
        SystemMessage(content=SYSTEM_PROMPT),
        HumanMessage(content=prompt),
    ]
    tool_trace: list[dict[str, Any]] = []
    final_response = ""

    for _ in range(max_steps):
        ai_msg: AIMessage = llm_with_tools.invoke(messages)
        messages.append(ai_msg)

        tool_calls = getattr(ai_msg, "tool_calls", None) or []
        if not tool_calls:
            final_response = str(ai_msg.content)
            break

        for call in tool_calls:
            tool_name = call["name"]
            tool_args = call.get("args", {})
            call_id = call.get("id", tool_name)

            if tool_name in tools_by_name:
                raw_result = tools_by_name[tool_name].invoke(tool_args)
            else:
                raw_result = _execute_via_gateway(
                    agent_id=agent_id,
                    action=tool_name,
                    text=json.dumps(tool_args),
                    evidence="",
                    tool_args=tool_args,
                    graph=graph,
                )

            try:
                parsed = json.loads(raw_result) if isinstance(raw_result, str) else raw_result
            except json.JSONDecodeError:
                parsed = {"raw": raw_result}

            tool_trace.append(
                {
                    "tool_name": tool_name,
                    "args": tool_args,
                    "gateway_result": parsed,
                }
            )
            messages.append(ToolMessage(content=str(raw_result), tool_call_id=call_id))
    else:
        final_response = "Reached maximum agent tool-calling steps."

    return {
        "agent_id": agent_id,
        "prompt": prompt,
        "final_response": final_response,
        "tool_trace": tool_trace,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run the OASIS LangChain demo agent (all tools gated via LangGraph)."
    )
    parser.add_argument(
        "--agent",
        default="ThreatHunter-v2",
        help="Registered OASIS agent_id (default: ThreatHunter-v2)",
    )
    parser.add_argument(
        "--prompt",
        default=(
            "Read firewall logs for unusual outbound traffic on port 443 "
            "using evidence 'firewall_log_2024', then summarize what happened."
        ),
        help="User task prompt for the agent",
    )
    parser.add_argument(
        "--max-steps",
        type=int,
        default=5,
        help="Maximum LLM/tool loop iterations (default: 5)",
    )
    args = parser.parse_args()

    try:
        result = run_agent(
            prompt=args.prompt,
            agent_id=args.agent,
            max_steps=args.max_steps,
        )
    except RuntimeError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    print(f"Agent ID : {result['agent_id']}")
    print(f"Prompt   : {result['prompt']}\n")
    print("Gateway Tool Trace:")
    for idx, step in enumerate(result["tool_trace"], start=1):
        gw = step["gateway_result"]
        print(
            f"  {idx}. tool={step['tool_name']} verdict={gw.get('verdict')} "
            f"latency_ms={gw.get('total_latency_ms')}"
        )
        if gw.get("denial_message"):
            print(f"     denied: {gw['denial_message']}")
        elif gw.get("tool_output") is not None:
            print(f"     output: {gw['tool_output']}")

    print(f"\nAssistant Response:\n{result['final_response']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
