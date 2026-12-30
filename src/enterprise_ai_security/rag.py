"""Permission-aware retrieval with tenant isolation."""

from __future__ import annotations

import threading
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

import yaml

from enterprise_ai_security.exceptions import PolicyDeniedError, TenantIsolationError
from enterprise_ai_security.models import SessionClaims

DEFAULT_CLASSIFICATION_SCOPES: Mapping[str, str] = MappingProxyType(
    {
        "public": "rag:read",
        "internal": "rag:read",
        "confidential": "rag:confidential",
        "restricted": "rag:restricted",
    }
)
DEFAULT_MODEL_EXPORT: Mapping[str, bool] = MappingProxyType(
    {
        "public": True,
        "internal": True,
        "confidential": False,
        "restricted": False,
    }
)
CLASSIFICATION_SCOPES: Mapping[str, str] = DEFAULT_CLASSIFICATION_SCOPES
MODEL_EXPORT: Mapping[str, bool] = DEFAULT_MODEL_EXPORT


def load_classification_policy(path: Path) -> tuple[dict[str, str], dict[str, bool]]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise PolicyDeniedError("data classification policy must be a mapping")
    section = raw.get("classifications")
    if not isinstance(section, dict) or not section:
        raise PolicyDeniedError("data classification policy must define classifications")
    scopes: dict[str, str] = {}
    model_export: dict[str, bool] = {}
    for name, cfg in section.items():
        if not isinstance(name, str) or not isinstance(cfg, dict):
            raise PolicyDeniedError("each classification entry must be a mapping")
        scope = cfg.get("rag_scope")
        export = cfg.get("model_export")
        if not isinstance(scope, str) or not scope.strip():
            raise PolicyDeniedError(f"classification {name} needs a non-empty rag_scope")
        if not isinstance(export, bool):
            raise PolicyDeniedError(f"classification {name} model_export must be a boolean")
        key = name.strip().lower()
        scopes[key] = scope
        model_export[key] = export
    return scopes, model_export


def _principal_matches(entry: str, claims: SessionClaims) -> bool:
    if entry.startswith("user:"):
        return entry == f"user:{claims.subject}"
    if entry.startswith("agent:"):
        return entry == f"agent:{claims.agent_id}"
    # Unprefixed legacy entries bind strictly to the subject so an agent_id
    # cannot collide with another user's subject identifier.
    return entry == claims.subject


@dataclass(frozen=True)
class Document:
    doc_id: str
    tenant_id: str
    classification: str
    body: str
    readers: frozenset[str]


class SecureRag:
    def __init__(
        self,
        documents: list[Document] | None = None,
        *,
        classification_policy_path: Path | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._documents = {doc.doc_id: doc for doc in documents or []}
        self._tuples: set[tuple[str, str, str]] = set()
        if classification_policy_path is not None:
            self._classification_scopes, self._model_export = load_classification_policy(classification_policy_path)
        else:
            self._classification_scopes = dict(DEFAULT_CLASSIFICATION_SCOPES)
            self._model_export = dict(DEFAULT_MODEL_EXPORT)

    def write_tuple(self, user: str, relation: str, obj: str) -> None:
        for field_name, value in (("user", user), ("relation", relation), ("obj", obj)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} must be a non-empty string")
        with self._lock:
            self._tuples.add((user, relation, obj))

    def add(self, document: Document) -> None:
        with self._lock:
            self._documents[document.doc_id] = document

    def authorize_document(self, claims: SessionClaims, document: Document) -> None:
        if not isinstance(document, Document):
            raise TenantIsolationError("document is not accessible")
        if document.tenant_id != claims.tenant_id:
            raise TenantIsolationError("document is not accessible")
        allowed_reader = any(_principal_matches(entry, claims) for entry in document.readers)
        target = f"document:{document.doc_id}"
        with self._lock:
            tuple_allowed = (
                (claims.subject, "reader", target) in self._tuples
                or (f"user:{claims.subject}", "reader", target) in self._tuples
                or (f"agent:{claims.agent_id}", "reader", target) in self._tuples
            )
        if not allowed_reader and not tuple_allowed:
            raise TenantIsolationError("document is not accessible")
        classification = document.classification.strip().lower()
        required_scope = self._classification_scopes.get(classification)
        if required_scope is None:
            raise TenantIsolationError("document classification is not recognized")
        if required_scope not in claims.scopes:
            raise TenantIsolationError(f"{classification} retrieval requires {required_scope}")

    def retrieve(self, claims: SessionClaims, doc_id: str) -> Document:
        if not isinstance(doc_id, str) or not doc_id.strip():
            raise TenantIsolationError("document is not accessible")
        with self._lock:
            document = self._documents.get(doc_id)
        if document is None:
            raise TenantIsolationError("document is not accessible")
        self.authorize_document(claims, document)
        return document

    def assert_model_export(self, document: Document) -> None:
        if not isinstance(document, Document):
            raise TenantIsolationError("document classification cannot be exported to a model")
        classification = document.classification.strip().lower()
        if not self._model_export.get(classification, False):
            raise TenantIsolationError("document classification cannot be exported to a model")
