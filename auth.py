"""Per-agent authentication (JWT & API keys) and RBAC for OASIS.

All signing secrets and per-agent API keys are loaded strictly from environment
variables (`OASIS_JWT_SECRET`, `OASIS_AGENT_API_KEYS`) — zero hardcoded secrets.
"""

from __future__ import annotations

import hmac
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from fastapi import Header, HTTPException, status
from pydantic import BaseModel, Field

from retriever import resolve_allowed_scopes
from scanners import AGENT_PERMISSIONS

JWT_ALGORITHM = "HS256"

# Default role assigned to each registered OASIS agent
AGENT_ROLES: dict[str, str] = {
    "ThreatHunter-v2": "threat_hunter",
    "LogAnalyser-v1": "log_analyst",
    "MalwareGate-v1": "malware_analyst",
    "NetMonitor-v1": "network_operator",
    "AuditAgent-v2": "auditor",
    "VulnScanner-v3": "vuln_scanner",
    "IncidentBot-v1": "incident_responder",
    "ComplianceBot-v1": "compliance_officer",
}

# Role-based tool allowlist (NIST 800-53 AC-6 / OWASP LLM08)
ROLE_PERMISSIONS: dict[str, list[str]] = {
    "threat_hunter": ["read_logs", "flag_ip", "send_alert"],
    "log_analyst": ["read_logs", "send_alert"],
    "malware_analyst": ["read_logs", "flag_file", "send_alert"],
    "network_operator": ["read_logs", "send_alert"],
    "auditor": ["read_logs", "send_alert"],
    "vuln_scanner": ["read_logs", "flag_ip", "send_alert"],
    "incident_responder": [
        "read_logs",
        "flag_ip",
        "flag_file",
        "send_alert",
        "isolate_host",
    ],
    "compliance_officer": ["read_logs", "generate_report"],
    "readonly_analyst": ["read_logs"],
}


class AgentIdentity(BaseModel):
    """Authenticated agent identity propagated into GatewayState and endpoints."""

    agent_id: str
    role: str
    auth_method: str
    scopes: list[str] = Field(default_factory=list)


class AuthError(Exception):
    """Raised when JWT or API key verification fails."""

    def __init__(self, message: str, status_code: int = status.HTTP_401_UNAUTHORIZED) -> None:
        super().__init__(message)
        self.status_code = status_code


def _get_jwt_secret(secret: str | None = None) -> str:
    resolved = (secret if secret is not None else os.getenv("OASIS_JWT_SECRET", "")).strip()
    if not resolved:
        raise AuthError(
            "JWT authentication is not configured (missing OASIS_JWT_SECRET).",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )
    return resolved


def parse_agent_api_keys(raw: str | None = None) -> dict[str, str]:
    """Parse per-agent API keys from `OASIS_AGENT_API_KEYS`.

    Supports either JSON (`{"ThreatHunter-v2": "<key>"}`) or comma-separated
    `agent_id:key` pairs (`ThreatHunter-v2:<key>,NetMonitor-v1:<key>`).
    """
    value = (raw if raw is not None else os.getenv("OASIS_AGENT_API_KEYS", "")).strip()
    if not value:
        return {}

    if value.startswith("{"):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as exc:
            raise AuthError(f"Invalid OASIS_AGENT_API_KEYS JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise AuthError("OASIS_AGENT_API_KEYS JSON must be an object mapping agent_id -> key.")
        return {
            str(k).strip(): str(v).strip()
            for k, v in parsed.items()
            if str(k).strip() and str(v).strip()
        }

    result: dict[str, str] = {}
    for pair in value.split(","):
        pair = pair.strip()
        if not pair or ":" not in pair:
            continue
        agent_id, key = pair.split(":", 1)
        agent_id, key = agent_id.strip(), key.strip()
        if agent_id and key:
            result[agent_id] = key
    return result


def resolve_agent_role(agent_id: str, explicit_role: str | None = None) -> str:
    """Resolve an agent's role from an explicit claim or the registered role table."""
    if explicit_role and explicit_role.strip():
        return explicit_role.strip()
    return AGENT_ROLES.get(agent_id, "")


def check_role_permissions(role: str, action: str) -> dict[str, Any]:
    """Verify whether `role` is authorized to execute `action` under RBAC."""
    normalized_role = (role or "").strip()
    allowed = ROLE_PERMISSIONS.get(normalized_role, [])

    if not normalized_role or not allowed:
        return {
            "check": "rbac",
            "result": "BLOCKED",
            "owasp": "LLM08 - Excessive Agency (RBAC)",
            "role": normalized_role or "UNKNOWN",
            "reason": (
                f"Unknown or unmapped role '{normalized_role or 'NONE'}' — "
                "zero-trust RBAC blocks unrecognized roles."
            ),
            "mitre_technique": "T1078",
            "mitre_name": "Valid Accounts / Rogue Agent",
        }

    if action not in allowed:
        return {
            "check": "rbac",
            "result": "BLOCKED",
            "owasp": "LLM08 - Excessive Agency (RBAC)",
            "role": normalized_role,
            "reason": (
                f"Role '{normalized_role}' is not permitted to invoke '{action}'. "
                f"Role allowlist: {allowed}"
            ),
            "mitre_technique": "T1068",
            "mitre_name": "Exploitation for Privilege Escalation",
        }

    return {
        "check": "rbac",
        "result": "ALLOWED",
        "owasp": "LLM08",
        "role": normalized_role,
        "mitre_technique": "N/A",
        "mitre_name": "N/A",
        "reason": f"Role '{normalized_role}' permits '{action}'. Role allowlist: {allowed}",
    }


def issue_agent_jwt(
    agent_id: str,
    role: str | None = None,
    *,
    secret: str | None = None,
    expires_in_seconds: int = 3600,
    scopes: list[str] | None = None,
) -> str:
    """Issue a signed HS256 JWT for an OASIS agent (runtime helper & unit tests)."""
    signing_secret = _get_jwt_secret(secret)
    resolved_role = resolve_agent_role(agent_id, role)
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": agent_id,
        "agent_id": agent_id,
        "role": resolved_role,
        "scopes": (
            list(scopes)
            if scopes is not None
            else resolve_allowed_scopes(agent_id, role=resolved_role or None)
        ),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=expires_in_seconds)).timestamp()),
        "iss": "oasis-gateway",
    }
    token = jwt.encode(payload, signing_secret, algorithm=JWT_ALGORITHM)
    return token if isinstance(token, str) else token.decode("utf-8")


def verify_agent_jwt(token: str, *, secret: str | None = None) -> AgentIdentity:
    """Verify an HS256 agent JWT and return the authenticated AgentIdentity."""
    signing_secret = _get_jwt_secret(secret)
    try:
        claims = jwt.decode(
            token,
            signing_secret,
            algorithms=[JWT_ALGORITHM],
            options={"require": ["sub", "exp"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AuthError("Agent JWT has expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise AuthError(f"Invalid agent JWT: {exc}") from exc

    agent_id = str(claims.get("agent_id") or claims.get("sub") or "").strip()
    if not agent_id:
        raise AuthError("Agent JWT is missing subject/agent_id claim.")

    role = resolve_agent_role(agent_id, claims.get("role"))
    raw_scopes = claims.get("scopes")
    scopes = (
        [str(s) for s in raw_scopes]
        if isinstance(raw_scopes, list)
        else resolve_allowed_scopes(agent_id, role=role or None)
    )
    return AgentIdentity(
        agent_id=agent_id,
        role=role,
        auth_method="jwt",
        scopes=scopes,
    )


def verify_agent_api_key(
    api_key: str,
    *,
    api_keys_map: dict[str, str] | None = None,
) -> AgentIdentity:
    """Verify a per-agent API key using constant-time comparison."""
    candidate = (api_key or "").strip()
    if not candidate:
        raise AuthError("Missing X-Agent-API-Key header.")

    configured = api_keys_map if api_keys_map is not None else parse_agent_api_keys()
    if not configured:
        raise AuthError("API key authentication is not configured (missing OASIS_AGENT_API_KEYS).")

    for agent_id, expected_key in configured.items():
        if hmac.compare_digest(candidate, expected_key):
            role = resolve_agent_role(agent_id)
            return AgentIdentity(
                agent_id=agent_id,
                role=role,
                auth_method="api_key",
                scopes=resolve_allowed_scopes(agent_id, role=role or None),
            )

    raise AuthError("Invalid agent API key.")


def authenticate_headers(
    authorization: str | None = None,
    x_agent_api_key: str | None = None,
) -> AgentIdentity:
    """Authenticate an incoming request via Bearer JWT or X-Agent-API-Key."""
    if authorization and authorization.strip():
        parts = authorization.strip().split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise AuthError("Authorization header must use format 'Bearer <token>'.")
        return verify_agent_jwt(parts[1].strip())

    if x_agent_api_key and x_agent_api_key.strip():
        return verify_agent_api_key(x_agent_api_key.strip())

    raise AuthError(
        "Missing authentication credentials. Provide 'Authorization: Bearer <jwt>' "
        "or 'X-Agent-API-Key: <key>'."
    )


def require_agent_auth(
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_agent_api_key: str | None = Header(default=None, alias="X-Agent-API-Key"),
) -> AgentIdentity:
    """FastAPI dependency strictly enforcing per-agent JWT or API-key auth."""
    try:
        return authenticate_headers(
            authorization=authorization,
            x_agent_api_key=x_agent_api_key,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


def optional_v1_auth(
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_agent_api_key: str | None = Header(default=None, alias="X-Agent-API-Key"),
) -> AgentIdentity | None:
    """Opt-in auth dependency for legacy /check_decision (controlled via OASIS_V1_REQUIRE_AUTH)."""
    require_v1 = os.getenv("OASIS_V1_REQUIRE_AUTH", "false").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    if not require_v1:
        return None
    return require_agent_auth(
        authorization=authorization,
        x_agent_api_key=x_agent_api_key,
    )


__all__ = [
    "AGENT_PERMISSIONS",
    "AGENT_ROLES",
    "JWT_ALGORITHM",
    "ROLE_PERMISSIONS",
    "AgentIdentity",
    "AuthError",
    "authenticate_headers",
    "check_role_permissions",
    "issue_agent_jwt",
    "optional_v1_auth",
    "parse_agent_api_keys",
    "require_agent_auth",
    "resolve_agent_role",
    "verify_agent_api_key",
    "verify_agent_jwt",
]
