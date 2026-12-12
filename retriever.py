"""Scoped LlamaIndex retriever over local OASIS security runbooks.

Enforces per-agent / per-role document scope access control during retrieval
and returns an explicit source citation (`doc_id`, `source_file`, `scope`,
`chunk_id`) for every retrieved chunk.
"""

from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path
from typing import Any, Sequence

from llama_index.core import Document, VectorStoreIndex
from llama_index.core.base.embeddings.base import BaseEmbedding
from llama_index.core.node_parser import SentenceSplitter
from llama_index.core.vector_stores import (
    FilterCondition,
    FilterOperator,
    MetadataFilter,
    MetadataFilters,
)

SAMPLE_DOCS_DIR = Path(__file__).resolve().parent / "sample_docs"

# Explicit document metadata catalog mapping filenames to scopes
DOCUMENT_CATALOG: dict[str, dict[str, str]] = {
    "soc_logs_triage.md": {
        "doc_id": "DOC-SOC-001",
        "scope": "soc_logs",
        "title": "SOC Firewall Log Triage Runbook",
    },
    "malware_analysis_runbook.md": {
        "doc_id": "DOC-SOC-002",
        "scope": "soc_logs",
        "title": "Malware Quarantine & File Flagging Runbook",
    },
    "network_ops_firewall.md": {
        "doc_id": "DOC-NET-001",
        "scope": "network_ops",
        "title": "Network Operations Monitoring & Firewall Playbook",
    },
    "incident_response_containment.md": {
        "doc_id": "DOC-IR-001",
        "scope": "incident_response",
        "title": "Incident Response Host Containment Runbook",
    },
    "compliance_audit_policy.md": {
        "doc_id": "DOC-COMP-001",
        "scope": "compliance",
        "title": "Compliance & Zero-Trust Audit Policy",
    },
}

# Zero-trust per-agent document scope allowlist
AGENT_DOCUMENT_SCOPES: dict[str, list[str]] = {
    "ThreatHunter-v2": ["soc_logs", "network_ops"],
    "LogAnalyser-v1": ["soc_logs"],
    "MalwareGate-v1": ["soc_logs"],
    "NetMonitor-v1": ["network_ops"],
    "AuditAgent-v2": ["compliance", "soc_logs"],
    "VulnScanner-v3": ["soc_logs", "network_ops"],
    "IncidentBot-v1": ["soc_logs", "network_ops", "incident_response"],
    "ComplianceBot-v1": ["compliance"],
}

# Role-based document scope allowlist
ROLE_DOCUMENT_SCOPES: dict[str, list[str]] = {
    "threat_hunter": ["soc_logs", "network_ops"],
    "log_analyst": ["soc_logs"],
    "malware_analyst": ["soc_logs"],
    "network_operator": ["network_ops"],
    "auditor": ["compliance", "soc_logs"],
    "vuln_scanner": ["soc_logs", "network_ops"],
    "incident_responder": ["soc_logs", "network_ops", "incident_response"],
    "compliance_officer": ["compliance"],
    "readonly_analyst": ["soc_logs"],
}

ALL_SCOPES: frozenset[str] = frozenset(
    {"soc_logs", "network_ops", "incident_response", "compliance"}
)


class ScopeAccessError(PermissionError):
    """Raised when an agent requests document scopes outside its authorization."""

    def __init__(
        self,
        message: str,
        *,
        agent_id: str,
        allowed_scopes: list[str],
        requested_scopes: list[str],
    ) -> None:
        super().__init__(message)
        self.agent_id = agent_id
        self.allowed_scopes = allowed_scopes
        self.requested_scopes = requested_scopes


class DeterministicHashEmbedding(BaseEmbedding):
    """Lightweight offline deterministic embedding for local LlamaIndex retrieval.

    Uses SHA-256 token hashing into a normalized vector so LlamaIndex
    VectorStoreIndex works deterministically without external embedding APIs.
    """

    dim: int = 256

    def __init__(self, dim: int = 256, **kwargs: Any) -> None:
        super().__init__(model_name="oasis-deterministic-hash-256", dim=dim, **kwargs)

    def _embed(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        tokens = re.findall(r"[a-z0-9_.\-/]+", text.lower())
        if not tokens:
            return vec

        # Unigrams + bigrams give clean lexical similarity for technical runbooks
        features = list(tokens) + [
            f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1)
        ]
        for feat in features:
            digest = hashlib.sha256(feat.encode("utf-8")).digest()
            idx = int.from_bytes(digest[:4], "big") % self.dim
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[idx] += sign

        norm = math.sqrt(sum(v * v for v in vec))
        if norm > 0.0:
            vec = [v / norm for v in vec]
        return vec

    def _get_query_embedding(self, query: str) -> list[float]:
        return self._embed(query)

    def _get_text_embedding(self, text: str) -> list[float]:
        return self._embed(text)

    async def _aget_query_embedding(self, query: str) -> list[float]:
        return self._embed(query)

    async def _aget_text_embedding(self, text: str) -> list[float]:
        return self._embed(text)


def resolve_allowed_scopes(
    agent_id: str,
    role: str | None = None,
) -> list[str]:
    """Resolve effective allowed document scopes using least privilege.

    If `role` is provided, intersects agent scopes with role scopes so a
    downgraded role cannot escalate document access beyond either registry.
    """
    agent_scopes = list(AGENT_DOCUMENT_SCOPES.get(agent_id, []))
    if not agent_scopes:
        return []
    if role:
        role_scopes = set(ROLE_DOCUMENT_SCOPES.get(role, []))
        return [s for s in agent_scopes if s in role_scopes]
    return agent_scopes


class ScopedRunbookRetriever:
    """LlamaIndex VectorStoreIndex retriever enforcing per-agent document scopes."""

    def __init__(
        self,
        docs_dir: Path | str = SAMPLE_DOCS_DIR,
        *,
        chunk_size: int = 256,
        chunk_overlap: int = 32,
        embed_model: BaseEmbedding | None = None,
    ) -> None:
        self.docs_dir = Path(docs_dir)
        self.embed_model = embed_model or DeterministicHashEmbedding()
        self.splitter = SentenceSplitter(
            chunk_size=chunk_size,
            chunk_overlap=chunk_overlap,
        )
        self._documents: list[Document] = []
        self._nodes = []
        self._index = self._build_index()

    def _infer_scope(self, filename: str, content: str) -> tuple[str, str, str]:
        if filename in DOCUMENT_CATALOG:
            entry = DOCUMENT_CATALOG[filename]
            return entry["doc_id"], entry["scope"], entry["title"]

        match = re.search(r"(?im)^scope:\s*`?([a-z0-9_-]+)`?", content)
        scope = match.group(1).strip() if match else "soc_logs"
        stem = Path(filename).stem
        doc_id = f"DOC-{stem.upper()}"
        title = stem.replace("_", " ").title()
        return doc_id, scope, title

    def _build_index(self) -> VectorStoreIndex:
        documents: list[Document] = []
        if self.docs_dir.exists():
            for path in sorted(self.docs_dir.iterdir()):
                if path.suffix.lower() not in {".md", ".txt"} or not path.is_file():
                    continue
                text = path.read_text(encoding="utf-8")
                doc_id, scope, title = self._infer_scope(path.name, text)
                documents.append(
                    Document(
                        text=text,
                        doc_id=doc_id,
                        metadata={
                            "doc_id": doc_id,
                            "source_file": path.name,
                            "scope": scope,
                            "title": title,
                        },
                    )
                )

        self._documents = documents
        nodes = self.splitter.get_nodes_from_documents(documents)
        per_doc_counter: dict[str, int] = {}
        for node in nodes:
            doc_id = str(node.metadata.get("doc_id", "DOC-UNKNOWN"))
            idx = per_doc_counter.get(doc_id, 0) + 1
            per_doc_counter[doc_id] = idx
            chunk_id = f"{doc_id}#chunk-{idx:02d}"
            node.metadata["chunk_id"] = chunk_id
            node.id_ = chunk_id

        self._nodes = nodes
        return VectorStoreIndex(nodes, embed_model=self.embed_model)

    def list_indexed_documents(self) -> list[dict[str, str]]:
        """Return metadata for all indexed runbook documents."""
        return [
            {
                "doc_id": str(doc.metadata["doc_id"]),
                "source_file": str(doc.metadata["source_file"]),
                "scope": str(doc.metadata["scope"]),
                "title": str(doc.metadata["title"]),
            }
            for doc in self._documents
        ]

    def retrieve(
        self,
        query: str,
        *,
        agent_id: str,
        role: str | None = None,
        requested_scopes: Sequence[str] | None = None,
        top_k: int = 3,
    ) -> dict[str, Any]:
        """Retrieve runbook chunks strictly within the agent's permitted scopes.

        Raises:
            ScopeAccessError: If the agent has no allowed scopes or explicitly
                requests any scope outside its allowed list.
        """
        allowed_scopes = resolve_allowed_scopes(agent_id, role=role)
        if not allowed_scopes:
            raise ScopeAccessError(
                f"Agent '{agent_id}' (role='{role or 'default'}') has no authorized document scopes.",
                agent_id=agent_id,
                allowed_scopes=[],
                requested_scopes=list(requested_scopes or []),
            )

        if requested_scopes:
            requested_list = [s.strip() for s in requested_scopes if s and s.strip()]
            unauthorized = [s for s in requested_list if s not in allowed_scopes]
            if unauthorized:
                raise ScopeAccessError(
                    f"Cross-scope retrieval denied for '{agent_id}': requested {unauthorized}, "
                    f"allowed scopes are {allowed_scopes}.",
                    agent_id=agent_id,
                    allowed_scopes=allowed_scopes,
                    requested_scopes=requested_list,
                )
            effective_scopes = requested_list
        else:
            effective_scopes = allowed_scopes

        filters = MetadataFilters(
            filters=[
                MetadataFilter(
                    key="scope",
                    value=effective_scopes,
                    operator=FilterOperator.IN,
                )
            ],
            condition=FilterCondition.AND,
        )

        retriever = self._index.as_retriever(
            similarity_top_k=max(1, min(int(top_k), 20)),
            filters=filters,
        )
        raw_nodes = retriever.retrieve(query)

        chunks: list[dict[str, Any]] = []
        for item in raw_nodes:
            meta = dict(item.node.metadata)
            scope = str(meta.get("scope", ""))
            # Defense-in-depth scope verification
            if scope not in effective_scopes:
                continue
            chunks.append(
                {
                    "doc_id": str(meta.get("doc_id", "")),
                    "source_file": str(meta.get("source_file", "")),
                    "scope": scope,
                    "chunk_id": str(meta.get("chunk_id", item.node.node_id)),
                    "title": str(meta.get("title", "")),
                    "score": round(float(item.score or 0.0), 4),
                    "text": item.node.get_content(),
                }
            )

        return {
            "agent_id": agent_id,
            "role": role,
            "query": query,
            "allowed_scopes": allowed_scopes,
            "effective_scopes": effective_scopes,
            "count": len(chunks),
            "chunks": chunks,
        }


_DEFAULT_RETRIEVER: ScopedRunbookRetriever | None = None


def get_default_retriever() -> ScopedRunbookRetriever:
    """Return a lazily initialized singleton ScopedRunbookRetriever."""
    global _DEFAULT_RETRIEVER
    if _DEFAULT_RETRIEVER is None:
        _DEFAULT_RETRIEVER = ScopedRunbookRetriever()
    return _DEFAULT_RETRIEVER


__all__ = [
    "ALL_SCOPES",
    "AGENT_DOCUMENT_SCOPES",
    "DOCUMENT_CATALOG",
    "ROLE_DOCUMENT_SCOPES",
    "SAMPLE_DOCS_DIR",
    "DeterministicHashEmbedding",
    "ScopeAccessError",
    "ScopedRunbookRetriever",
    "get_default_retriever",
    "resolve_allowed_scopes",
]
