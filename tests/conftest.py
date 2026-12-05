from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from src.engine.audit_ledger import AuditLedger
from src.engine.pipeline import AgentCircuitBreaker, AuditEngine
from src.engine.policy import PolicyStore
from src.engine.tier2_semantic import SemanticClassifier, load_or_train
from src.models.schemas import CallTranscript

IST = timezone(timedelta(hours=5, minutes=30))

OPENING = [
    ("agent", "hello, this is Priya from Asteria Bank. this call is recorded for quality and training purposes"),
    ("customer", "hi"),
    ("agent", "may I have your registered date of birth to verify your identity"),
    ("customer", "my date of birth is 3 march 1990"),
    ("agent", "thank you for verifying"),
]


@pytest.fixture(scope="session")
def classifier() -> SemanticClassifier:
    return load_or_train()


@pytest.fixture(scope="session")
def store() -> PolicyStore:
    return PolicyStore()


@pytest.fixture()
def engine(store: PolicyStore, classifier: SemanticClassifier) -> AuditEngine:
    # Breaker effectively disabled so per-test verdicts are independent of history.
    return AuditEngine(store, classifier, ledger=AuditLedger(), breaker=AgentCircuitBreaker(10**6, 10**6, 1, 1))


@pytest.fixture()
def rules_engine(store: PolicyStore) -> AuditEngine:
    """Deterministic tiers only (Tier 1 + FSM)."""
    return AuditEngine(store, None, ledger=AuditLedger(), breaker=AgentCircuitBreaker(10**6, 10**6, 1, 1))


def make_call(turns: list[tuple[str, str]], *, product: str = "personal_loan", call_type: str = "sales",
              started_at: datetime | None = None, call_id: str = "t-1", agent_id: str = "agent-t") -> CallTranscript:
    data: dict[str, Any] = {
        "call_id": call_id,
        "agent_id": agent_id,
        "product": product,
        "call_type": call_type,
        "started_at": (started_at or datetime(2026, 12, 1, 11, 0, tzinfo=IST)).isoformat(),
        "utterances": [{"idx": i, "speaker": s, "text": t, "t_offset_ms": i * 1000} for i, (s, t) in enumerate(turns)],
    }
    return CallTranscript.model_validate(data)


def with_opening(*turns: tuple[str, str]) -> list[tuple[str, str]]:
    return [*OPENING, *turns]
