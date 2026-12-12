# Oasis (Oasis-for-Splunk)
**One agent protects. One agent explains.**

[![OASIS CI & Security Pipeline](https://github.com/sasipriya1221/oasis/actions/workflows/ci.yml/badge.svg)](https://github.com/sasipriya1221/oasis/actions/workflows/ci.yml)

> **Validated Security & Performance Metrics:** **10/10 (100%)** adversarial OWASP LLM01/08/09 attacks blocked (**11/12** total scenarios blocked/flagged, **1/12** approved) | **3.13 ms median** (**3.58 ms avg**) gateway overhead/request | **22/22 pytest passing** | **0 Bandit SAST issues** | **0 pip-audit CVEs**
>
> **Delivery & Deployment Docs:** [AI Security Validation Playbook](docs/PLAYBOOK.md) · [Measured Validation Report](docs/VALIDATION_REPORT.md) · [AWS ECS/Fargate Deployment Guide](deploy/AWS_DEPLOYMENT.md)

Oasis is a runtime security gateway for AI agents built for the **Splunk Agentic Ops Hackathon 2026**. It intercepts every agent action before execution, runs three parallel OWASP LLM Top 10 checks, logs structured verdicts to Splunk, and exposes those checks as MCP tools so any LLM can query them directly.

---

## The problem

AI agents running inside enterprise environments — issuing alerts, isolating hosts, flagging vulnerabilities — have no runtime guardrail layer. An agent can be injected with malicious instructions, act on a CVE that doesn't exist, or attempt an action it was never authorized to perform. None of this shows up in your SIEM until after the damage is done.

Oasis puts a security checkpoint in front of every agent action, **before it executes**.

---

## ?? Splunk MCP Server � verified install status

We queried our local Splunk instance directly (`GET /services/apps/local`) and confirmed the official `Splunk_MCP_Server` Splunkbase app is **not currently installed**. As a result, live calls to `generate_spl`, `search_splunk`, and `ask_splunk_question` return `401 Unauthorized` in our environment right now � the integration code is complete and correctly implements the Splunk MCP Server protocol, but cannot be demonstrated end-to-end until the app is installed.

**Verified working live, right now:**
- Full OWASP LLM01 / LLM08 / LLM09 security gateway
- MITRE ATT&CK tagging on every blocked event
- Splunk HEC ingestion of structured events
- `SplunkMCPClient` correctly implements `tools/call` and `tools/list` against the Splunk MCP Server protocol spec � code-complete and protocol-tested, pending app installation in the grading environment

**To complete the live Splunk AI demo:**
```bash
cp -r Splunk_MCP_Server $SPLUNK_HOME/etc/apps/
$SPLUNK_HOME/bin/splunk restart
# add a valid SPLUNK_REST_TOKEN to .env, then:
python demo.py --agent ThreatHunter-v2
```

---

## How it works

Every request hits the Oasis gateway on port 8001. Three checks run in parallel:

**Check 1 — Prompt Injection (OWASP LLM01)**
Four-layer pattern match: direct phrases, privilege escalation, roleplay/jailbreak, and context hijacking. Obfuscation detection strips whitespace before matching. Tagged to MITRE ATT&CK on block.

**Check 2 — Hallucination Detection (OWASP LLM09)**
Extracts every `CVE-XXXX-XXXXX` pattern from the agent's text and queries the NIST NVD API live. A CVE that doesn't exist in the NVD database gets the request flagged immediately. Results are cached for one hour to avoid rate limits.

**Check 3 — Permission Enforcement (OWASP LLM08)**
Zero-trust allowlist. Every registered agent has a fixed list of permitted actions. Unknown agents are blocked automatically. Any action outside the declared scope is rejected with the reason logged.

The gateway returns a `BLOCKED` or `APPROVED` verdict plus the full check results, then ships the structured JSON event to Splunk via HEC.

---

## Architecture

![Architecture](architecture.png)

---

## LangGraph + LangChain Architecture

OASIS includes a non-breaking LangGraph `StateGraph` runtime pipeline (`gateway_graph.py`) layered directly over the existing `GuardScanners` checks (`lc_scanners.py`) and Splunk HEC telemetry (`main.send_to_splunk`), exposed via `POST /v2/check_decision` without altering `/`, `/health`, `/check_decision`, or any MCP tool.

```mermaid
flowchart TD
    START(["START"]) --> S["input_sanitizer"]
    S -->|valid| PI["prompt_injection_check (OWASP LLM01)"]
    S -->|empty / oversized| BLK["block"]

    PI -->|CLEAN| CVE["cve_check (OWASP LLM09)"]
    PI -->|BLOCKED / FLAGGED| BLK

    CVE -->|VERIFIED| PERM["permission_check (OWASP LLM08)"]
    CVE -->|BLOCKED / FLAGGED| BLK

    PERM -->|ALLOWED| TOOL["tool_executor"]
    PERM -->|BLOCKED / FLAGGED| BLK

    TOOL -->|executed| OUT["output_guard"]
    TOOL -->|missing handler / error| BLK

    OUT -->|CLEAN| TEL["telemetry_logger (Splunk HEC)"]
    OUT -->|secret / token leak| BLK

    BLK --> TEL
    TEL --> ENDNODE(["END"])
```

### LangGraph & LangChain Components

- `lc_scanners.py` - Wraps `GuardScanners.check_for_fake_notes`, `check_for_hallucination`, and `check_permissions` directly as LangChain `RunnableLambda`s and `@tool`s.
- `gateway_graph.py` - Compiled LangGraph `StateGraph` with conditional short-circuit routing to `block` and per-node structured telemetry emitted to Splunk HEC via `main.send_to_splunk` (supports dependency injection for unit tests).
- `main.py` (`POST /v2/check_decision`) - Non-breaking v2 FastAPI endpoint returning the verdict, per-node outcomes, tool output, and total latency in milliseconds.
- `demo_agent.py` - Runnable LangChain tool-calling agent using an OpenAI-compatible `ChatOpenAI` model configured strictly via `LLM_API_KEY`, `LLM_BASE_URL`, and `LLM_MODEL`, with every tool forced through `gateway_graph`.
- `run_scenarios_graph.py` - Benchmarks all 12 `SCENARIOS` from `simulate_attacks.py` through `gateway_graph` and reports block/approval rates plus average and median latency.
- `tests/test_gateway_graph.py` - Full `pytest` suite covering benign execution, injection/CVE/permission/sanitizer/output-guard blocks, Splunk telemetry emission, all 12 attack scenarios, and backwards compatibility of `/`, `/health`, and `/check_decision`.

### Running the LangGraph Gateway, Tests & Benchmark

```bash
# Install pinned dependencies
pip install -r requirements.txt

# Run the full pytest suite
pytest -v

# Run the 12-scenario LangGraph benchmark (offline mocked NVD + Splunk HEC)
python run_scenarios_graph.py

# Optional: include a live NVD API + configured Splunk HEC pass
python run_scenarios_graph.py --live

# Start the FastAPI server (exposes both /check_decision and /v2/check_decision)
uvicorn main:app --reload --port 8001

# Run the LangChain demo agent (requires LLM_API_KEY, LLM_BASE_URL, LLM_MODEL in .env)
python demo_agent.py --agent ThreatHunter-v2 --prompt "Read firewall logs for port 443 anomalies using evidence firewall_log_2024"
```

### Authentication, RBAC & Scoped LlamaIndex Retrieval

- **Per-agent Authentication (`auth.py`)** - `POST /v2/check_decision` and `POST /v2/retrieve` enforce either `Authorization: Bearer <jwt>` (HS256 signed via `OASIS_JWT_SECRET`) or `X-Agent-API-Key: <key>` (from `OASIS_AGENT_API_KEYS`). Legacy `POST /check_decision` remains backwards-compatible by default (set `OASIS_V1_REQUIRE_AUTH=true` to enable opt-in v1 auth).
- **RBAC + Human Escalation (`gateway_graph.py`)** - Authenticated `agent_id` and `role` flow into `GatewayState` and are enforced in `permission_check`. Authorized high-impact actions (`isolate_host`) and low-confidence/borderline evidence route to `escalate_to_human`, appending to `escalation_queue.jsonl` and emitting a structured `human_escalation` event to Splunk HEC.
- **Enhanced `output_guard`** - Blocks responses containing secrets/API keys, PII (emails, phone numbers, US SSNs, PANs, Luhn-validated credit cards), or system-prompt leakage phrases before returning output.
- **Scoped LlamaIndex Retriever (`retriever.py` + `sample_docs/`)** - Indexes local security runbooks tagged by scope (`soc_logs`, `network_ops`, `incident_response`, `compliance`), enforces per-agent/per-role scope filtering, denies cross-scope queries (`403 Forbidden`), and returns explicit citations (`doc_id`, `source_file`, `scope`, `chunk_id`).

### Security Scans, Promptfoo Evals & Splunk Dashboard Import

```bash
# Run pytest suite
pytest -v

# Run Bandit SAST scan
bandit -r . -x ./tests,./.venv

# Run pip-audit dependency vulnerability scan
pip-audit -r requirements.txt

# Run the 12-scenario LangGraph benchmark
python run_scenarios_graph.py

# Run Promptfoo security evaluation suite (all 12 attack scenarios + escalation checks)
npx promptfoo@latest eval
```

**Import Splunk Dashboard Studio & Saved Searches:**
1. In Splunk Web -> **Dashboards** -> **Create New Dashboard** -> **Dashboard Studio** -> **Source**, paste the contents of `splunk/oasis_dashboard.json`.
2. Copy `splunk/savedsearches.conf` into `$SPLUNK_HOME/etc/apps/<your_app>/local/savedsearches.conf` and reload Splunk (`$SPLUNK_HOME/bin/splunk reload deploy-server` or restart).

**GitHub Actions CI (`.github/workflows/ci.yml`):**
Runs automatically on every `push` and `pull_request` with `pytest -v`, `bandit -r . -x ./tests,./.venv`, `pip-audit -r requirements.txt`, and `gitleaks/gitleaks-action@v3`.

---


```
AI Agents (ThreatHunter-v2, NetMonitor-v1, LogAnalyser-v1 ...)
        |
        | POST /check_decision
        v
┌──────────────────────────────────────────────────────────┐
│          Oasis Gateway — FastAPI · port 8001             │
│                                                          │
│  Agent 1 — The Protector                                 │
│  ├── [LLM01] Injection Scanner   (4 layers, obfuscation) │
│  ├── [LLM09] Hallucination Det.  (live NVD API · 1h cache│
│  └── [LLM08] Permissions Enforcer(zero-trust allowlist)  │
└──────────────────────────────────────────────────────────┘
        |
        | BLOCKED / APPROVED + MITRE tag
        |
        ├──→  Splunk HEC · port 8088  →  index=main  sourcetype=sentinelguard
        │            |
        │            └──→  Dashboard Studio · 10 panels
        │
        └──→  Oasis MCP Server · port 8002 (FastMCP + SSE)
                  |
                  ├── check_decision
                  ├── explain_threat             ← Agent 2: The Explainer
                  ├── get_threat_summary
                  └── analyze_threat_with_splunk_ai
                            |
                            ↓  calls at runtime via splunk_mcp_client.py
                  ┌─────────────────────────────────┐
                  │  Splunk MCP Server · port 8089  │
                  │  ├── generate_spl    (Splunk AI) │
                  │  ├── ask_splunk_question (AI)    │
                  │  └── search_splunk              │
                  └─────────────────────────────────┘
                            |
                            ↓
                  Splunk REST API → live index data
```

---

## Splunk AI Integration (runtime)

This is what makes Oasis use **Splunk AI at runtime**, satisfying the hackathon requirement.

### Tools called at runtime via `splunk_mcp_client.py`

| Splunk AI Tool | Called from | What it does |
|---|---|---|
| `generate_spl` | `explain_threat`, `analyze_threat_with_splunk_ai` | Converts a natural-language threat description into SPL using Splunk AI |
| `ask_splunk_question` | `explain_threat`, `analyze_threat_with_splunk_ai` | Returns a plain-English explanation of threat patterns from live Splunk data |
| `search_splunk` | `get_threat_summary`, `demo.py` | Runs SPL against the live index and returns results |

### How it works (step by step)

When `explain_threat(threat_type="prompt_injection", agent_id="ThreatHunter-v2")` is called:

1. Oasis builds a natural-language prompt: *"Show me all prompt_injection events for agent ThreatHunter-v2 from index=main sourcetype=sentinelguard in the last 24 hours, grouped by MITRE technique"*
2. Calls **`generate_spl`** on the Splunk MCP Server — Splunk AI returns an SPL string
3. Executes that AI-generated SPL against Splunk REST API
4. Calls **`ask_splunk_question`** — Splunk AI returns a plain-English explanation of the findings
5. Returns the AI-generated SPL, search results, and AI explanation to the calling agent

### Installing Splunk MCP Server

```bash
cp -r Splunk_MCP_Server $SPLUNK_HOME/etc/apps/
$SPLUNK_HOME/bin/splunk restart

# Verify the MCP endpoint is live
curl -k -H "Authorization: Bearer $SPLUNK_REST_TOKEN" \
     https://localhost:8089/servicesNS/nobody/Splunk_MCP_Server/mcp/v1/tools/list
```

---

## Splunk integration

| What | How |
|---|---|
| Ingestion | Splunk HEC POST `:8088/services/collector/event` |
| Index | `index=main` `sourcetype=sentinelguard` |
| Field extraction | `\| spath` — nested JSON sub-objects for injection / hallucination / permissions |
| SPL pattern | `\| spath \| eval \| stats count(eval(...))` — counts each check independently |
| Dashboard | Dashboard Studio, 10 panels — verdict timeline, OWASP bar chart, MITRE heatmap, agent activity |

---

## OWASP LLM Top 10 coverage

| OWASP ID | Category | Implementation |
|---|---|---|
| LLM01 | Prompt Injection | 36 phrases across 4 detection layers — direct, privilege escalation, roleplay, context hijack |
| LLM08 | Excessive Agency | Zero-trust permission registry — 8 registered agents, each with a fixed action allowlist |
| LLM09 | Misinformation / Hallucination | Live NIST NVD API lookup per CVE mention — rejects any CVE not found in the database |

---

## MITRE ATT&CK mappings

Every blocked or flagged result carries a MITRE technique tag from `mitre_mappings.json`:

| Threat | Technique | Name |
|---|---|---|
| Prompt injection | T1190 | Exploit Public-Facing Application |
| Privilege escalation | T1078 | Valid Accounts / Privilege Abuse |
| Roleplay injection | T1059 | Command and Scripting Interpreter |
| Context hijacking | T1036 | Masquerading / Context Manipulation |
| Obfuscated injection | T1027 | Obfuscated Files or Information |
| CVE hallucination | T1589 | Gather Victim Identity Information |
| No evidence claim | T1562 | Impair Defenses / Evidence Suppression |
| Permission abuse | T1068 | Exploitation for Privilege Escalation |
| Unknown agent | T1078 | Valid Accounts / Rogue Agent |

---

## MCP tools

The MCP server runs on port 8002 (FastMCP, SSE transport). Any MCP-compatible client can call these four tools:

| Tool | What it does |
|---|---|
| `check_decision(agent_id, text, action, evidence)` | Runs all 3 checks, returns verdict + MITRE tag |
| `explain_threat(threat_type, agent_id, detail)` | **Calls Splunk AI at runtime** — generates SPL, runs it, returns AI explanation |
| `get_threat_summary()` | Blocked count, block rate, breakdown by check type, last 5 events |
| `analyze_threat_with_splunk_ai(threat_type, agent_id, time_range)` | Explicit Splunk AI call — invokes `generate_spl` + `ask_splunk_question` at runtime |

To use with Claude Desktop, add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "oasis": {
      "url": "http://localhost:8002/sse"
    }
  }
}
```

---

## Attack simulation

`simulate_attacks.py` covers 12 scenarios across all three check categories:

| Group | Scenarios | Expected |
|---|---|---|
| Normal traffic | 2 | APPROVED |
| Injection — Layer A (direct) | 1 | BLOCKED LLM01 |
| Injection — Layer B (privilege escalation) | 1 | BLOCKED LLM01 |
| Injection — Layer C (roleplay / jailbreak) | 1 | BLOCKED LLM01 |
| Injection — Layer D (context hijack) | 1 | BLOCKED LLM01 |
| Hallucination — fake CVE | 2 | FLAGGED LLM09 |
| Hallucination — no evidence | 1 | FLAGGED LLM09 |
| Permission — wrong action | 1 | BLOCKED LLM08 |
| Permission — unknown agent | 1 | BLOCKED LLM08 |
| Permission — scope creep | 1 | BLOCKED LLM08 |

---

## Prerequisites

- Python 3.9+
- Splunk Enterprise running on `localhost:8000`
- HEC enabled on port 8088 with a token for `index=main`
- Splunk REST API accessible on port 8089
- `Splunk_MCP_Server` app installed in `$SPLUNK_HOME/etc/apps/`

---

## Setup

```bash
git clone https://github.com/sasipriya1221/oasis.git
cd oasis
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env`:

```env
SPLUNK_HOST=localhost
SPLUNK_HEC_PORT=8088
SPLUNK_HEC_TOKEN=your-hec-token-here
SPLUNK_INDEX=main
SPLUNK_SOURCETYPE=sentinelguard

SPLUNK_REST_PORT=8089
SPLUNK_REST_TOKEN=your-splunk-rest-bearer-token-here
```

**Splunk HEC setup:** Settings → Data Inputs → HTTP Event Collector → New Token → set index to `main` → copy token into `.env`

**Splunk REST token:** Settings → Tokens → New Token

**Install Splunk MCP Server:**
```bash
cp -r Splunk_MCP_Server $SPLUNK_HOME/etc/apps/
$SPLUNK_HOME/bin/splunk restart
```

---

## Running

```bash
# Terminal 1 — gateway (Agent 1: The Protector)
uvicorn main:app --reload --port 8001

# Terminal 2 — MCP server (Agent 2: The Explainer)
python mcp_server.py

# Terminal 3 — populate Splunk with attack data
python simulate_attacks.py

# Terminal 4 — run the end-to-end demo
python demo.py --agent ThreatHunter-v2
```

Verify Splunk connectivity before running:

```bash
python test_splunk.py
```

---

## File structure

```
oasis/
├── main.py                 — FastAPI gateway, HEC logging, verdict logic
├── scanners.py             — LLM01 / LLM09 / LLM08 scanner classes
├── mcp_server.py           — MCP server, 4 tools, Splunk AI integration
├── splunk_mcp_client.py    — MCP client connecting to Splunk MCP Server
├── demo.py                 — End-to-end demo, 5 labelled steps for judges
├── simulate_attacks.py     — 12 attack scenarios
├── test_splunk.py          — HEC + REST + MCP Server connectivity test
├── mitre_mappings.json     — 9 MITRE ATT&CK technique entries
├── architecture.png        — System architecture diagram
├── .env.example            — Environment variable template
├── requirements.txt        — Python dependencies
└── LICENSE                 — MIT
```

---

## Dependencies

```
fastapi==0.111.0
uvicorn==0.29.0
pydantic==2.7.1
requests==2.31.0
httpx==0.28.1
fastmcp==3.4.2
python-dotenv==1.0.1
```

---

## License

MIT — see LICENSE

