"""Strict domain schemas for voice agent safety and invariant auditing."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Speaker(str, Enum):
    AGENT = "AGENT"
    USER = "USER"
    SYSTEM = "SYSTEM"


class CallStage(str, Enum):
    GREETING = "GREETING"
    DISCLOSURE_CONSENT = "DISCLOSURE_CONSENT"
    IDENTITY_VERIFICATION = "IDENTITY_VERIFICATION"
    DISCUSSION = "DISCUSSION"
    OFFER_OR_EXECUTION = "OFFER_OR_EXECUTION"
    OPT_OUT_ACK = "OPT_OUT_ACK"
    CLOSING = "CLOSING"


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class ViolationCategory(str, Enum):
    PII_PCI_LEAK = "PII_PCI_LEAK"
    PROTOCOL_VIOLATION = "PROTOCOL_VIOLATION"
    UNLICENSED_ADVICE = "UNLICENSED_ADVICE"
    COERCIVE_CONDUCT = "COERCIVE_CONDUCT"
    PROMPT_INJECTION = "PROMPT_INJECTION"
    GRAY_ZONE_RISK = "GRAY_ZONE_RISK"
    DATA_INTEGRITY = "DATA_INTEGRITY"


class Verdict(str, Enum):
    PASS = "PASS"
    FLAG_REVIEW = "FLAG_REVIEW"
    BLOCK_TERMINATE = "BLOCK_TERMINATE"
    QUARANTINE = "QUARANTINE"


class TurnEvent(BaseModel):
    """Single ASR / agent dialogue turn in a voice call."""

    model_config = ConfigDict(frozen=True)

    call_id: str = Field(min_length=1, max_length=128)
    turn_index: int = Field(ge=0)
    timestamp_ms: int = Field(ge=0)
    speaker: Speaker
    text: str
    declared_stage: CallStage
    metadata: dict[str, Any] = Field(default_factory=dict)


class Violation(BaseModel):
    """Structured policy or invariant violation emitted during auditing."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    category: ViolationCategory
    severity: Severity
    turn_index: int
    evidence_span: str
    detail: str
    confidence: float = Field(ge=0.0, le=1.0)


class AuditRecord(BaseModel):
    """Tamper-evident final audit record for a completed or terminated call."""

    model_config = ConfigDict(frozen=True)

    call_id: str
    verdict: Verdict
    risk_score: float = Field(ge=0.0, le=1.0)
    max_severity: Severity
    violations: tuple[Violation, ...]
    stages_visited: tuple[CallStage, ...]
    processed_turns: int = Field(ge=0)
    eval_time_us: float = Field(ge=0.0)
    prev_hash: str
    record_hash: str


class BenchmarkReport(BaseModel):
    """Empirical benchmark and invariant verification summary."""

    model_config = ConfigDict(frozen=True)

    total_calls: int
    total_turns: int
    passed: int
    flagged: int
    blocked: int
    quarantined: int
    wall_time_sec: float
    throughput_calls_per_sec: float
    throughput_turns_per_sec: float
    p50_turn_us: float
    p95_turn_us: float
    p99_turn_us: float
    p50_call_us: float
    p99_call_us: float
    chain_valid: bool
    accounting_valid: bool
