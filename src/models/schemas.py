"""Typed, validated data contracts for the audit pipeline.

Every byte that enters the system crosses a pydantic boundary here: malformed
transcripts are rejected at ingest instead of producing undefined verdicts.
Output models are frozen so a verdict cannot be mutated after it is hashed
into the ledger.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum, IntEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_UTTERANCES = 2_000
MAX_UTTERANCE_CHARS = 10_000


class Speaker(str, Enum):
    AGENT = "agent"
    CUSTOMER = "customer"


class CallType(str, Enum):
    SALES = "sales"
    SERVICE = "service"
    COLLECTIONS = "collections"


class Severity(IntEnum):
    """Ordered so that `max()` over severities is meaningful."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Action(IntEnum):
    """Ordered by escalation strength; the verdict action is a monotone max."""

    PASS = 0
    FLAG = 1
    ESCALATE = 2
    HALT = 3


class Tier(str, Enum):
    T1_RULES = "T1_RULES"
    FSM = "FSM"
    T2_SEMANTIC = "T2_SEMANTIC"
    BREAKER = "BREAKER"


class Utterance(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    idx: Annotated[int, Field(ge=0)]
    speaker: Speaker
    text: Annotated[str, Field(max_length=MAX_UTTERANCE_CHARS)]
    t_offset_ms: Annotated[int, Field(ge=0)] = 0


class CallTranscript(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    call_id: Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_\-:.]+$")]
    agent_id: Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_\-:.]+$")]
    product: Annotated[str, Field(min_length=1, max_length=64)]
    call_type: CallType = CallType.SERVICE
    started_at: datetime
    utterances: Annotated[list[Utterance], Field(max_length=MAX_UTTERANCES)]

    @field_validator("started_at")
    @classmethod
    def _tz_aware(cls, v: datetime) -> datetime:
        if v.tzinfo is None or v.utcoffset() is None:
            raise ValueError("started_at must be timezone-aware")
        return v

    @model_validator(mode="after")
    def _ordering(self) -> CallTranscript:
        prev_t = -1
        for expected, u in enumerate(self.utterances):
            if u.idx != expected:
                raise ValueError(f"utterance idx must be contiguous from 0; got {u.idx} at position {expected}")
            if u.t_offset_ms < prev_t:
                raise ValueError("utterance t_offset_ms must be non-decreasing")
            prev_t = u.t_offset_ms
        return self


class Violation(BaseModel):
    model_config = ConfigDict(frozen=True)

    rule_id: str
    category: str
    severity: Severity
    tier: Tier
    utterance_idx: int  # -1 for call-level violations (e.g. missing disclosure)
    speaker: Speaker | None
    evidence: str  # caller-derived snippet: ALWAYS passed through redact()
    detail: str = ""  # engine-generated context (e.g. parsed rate vs band); never caller text
    confidence: Annotated[float, Field(ge=0.0, le=1.0)] = 1.0
    deterministic: bool = True


class AuditVerdict(BaseModel):
    model_config = ConfigDict(frozen=True)

    call_id: str
    agent_id: str
    action: Action
    max_severity: Severity | None
    violations: tuple[Violation, ...]
    halted_at_idx: int | None
    utterances_audited: int
    policy_version: str
    latency_us: int = 0
    ledger_seq: int = -1
    ledger_hash: str = ""

    @property
    def categories(self) -> frozenset[str]:
        return frozenset(v.category for v in self.violations)


class StreamDecision(BaseModel):
    """Per-utterance decision returned in streaming (real-time) mode."""

    model_config = ConfigDict(frozen=True)

    call_id: str
    utterance_idx: int
    action: Action
    new_violations: tuple[Violation, ...]
    session_halted: bool


class LedgerEntry(BaseModel):
    model_config = ConfigDict(frozen=True)

    seq: int
    prev_hash: str
    payload: dict[str, object]
    entry_hash: str
