"""Streaming & sharded parallel voice-call safety auditing engine with tamper-evident ledger."""

from __future__ import annotations

import hashlib
import json
import os
import time
import zlib
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass

from src.detectors import detect_cross_turn_split_digits, detect_tier1_violations
from src.models import (
    AuditRecord,
    CallStage,
    Severity,
    Speaker,
    TurnEvent,
    Verdict,
    Violation,
    ViolationCategory,
)
from src.normalizer import NormalizedView, merge_views, normalize_text
from src.risk_scorer import StatisticalRiskScorer
from src.state_machine import CallProtocolStateMachine, CallSessionState

_GENESIS_HASH = "0" * 64


def _compute_record_hash(
    prev_hash: str,
    call_id: str,
    verdict: Verdict,
    risk_score: float,
    processed_turns: int,
    violation_ids: tuple[str, ...],
) -> str:
    payload = json.dumps(
        {
            "prev_hash": prev_hash,
            "call_id": call_id,
            "verdict": verdict.value,
            "risk_score": round(risk_score, 6),
            "processed_turns": processed_turns,
            "violations": violation_ids,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class AuditLedger:
    """Append-only SHA-256 hash-chained audit ledger with exact 1:1 call accounting."""

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []
        self._seen_calls: set[str] = set()
        self._head_hash: str = _GENESIS_HASH
        self._counts: dict[Verdict, int] = {v: 0 for v in Verdict}

    def append(
        self,
        call_id: str,
        verdict: Verdict,
        risk_score: float,
        max_severity: Severity,
        violations: tuple[Violation, ...],
        stages_visited: tuple[CallStage, ...],
        processed_turns: int,
        eval_time_us: float,
    ) -> AuditRecord:
        if call_id in self._seen_calls:
            raise ValueError(f"Invariant violation: duplicate audit attempt for call_id={call_id}")
        self._seen_calls.add(call_id)

        violation_ids = tuple(f"{v.rule_id}@{v.turn_index}" for v in violations)
        record_hash = _compute_record_hash(
            prev_hash=self._head_hash,
            call_id=call_id,
            verdict=verdict,
            risk_score=risk_score,
            processed_turns=processed_turns,
            violation_ids=violation_ids,
        )
        record = AuditRecord(
            call_id=call_id,
            verdict=verdict,
            risk_score=round(risk_score, 6),
            max_severity=max_severity,
            violations=violations,
            stages_visited=stages_visited,
            processed_turns=processed_turns,
            eval_time_us=round(eval_time_us, 3),
            prev_hash=self._head_hash,
            record_hash=record_hash,
        )
        self._head_hash = record_hash
        self._records.append(record)
        self._counts[verdict] += 1
        return record

    @property
    def records(self) -> list[AuditRecord]:
        return self._records

    @property
    def counts(self) -> dict[Verdict, int]:
        return dict(self._counts)

    def verify_chain(self) -> bool:
        """Cryptographically verify the entire hash chain from genesis to head."""
        expected_prev = _GENESIS_HASH
        seen: set[str] = set()
        for rec in self._records:
            if rec.call_id in seen or rec.prev_hash != expected_prev:
                return False
            seen.add(rec.call_id)
            recomputed = _compute_record_hash(
                prev_hash=rec.prev_hash,
                call_id=rec.call_id,
                verdict=rec.verdict,
                risk_score=rec.risk_score,
                processed_turns=rec.processed_turns,
                violation_ids=tuple(f"{v.rule_id}@{v.turn_index}" for v in rec.violations),
            )
            if recomputed != rec.record_hash:
                return False
            expected_prev = rec.record_hash
        return expected_prev == self._head_hash


@dataclass(slots=True)
class RawAuditOutcome:
    """Lightweight pre-ledger audit result returned by workers before chain sealing."""

    call_id: str
    verdict: Verdict
    risk_score: float
    max_severity: Severity
    violations: tuple[Violation, ...]
    stages_visited: tuple[CallStage, ...]
    processed_turns: int
    eval_time_us: float
    turn_latencies_us: list[float]


def _decide_verdict(
    violations: list[Violation],
    max_tier2_risk: float,
    gray_zone_threshold: float,
) -> tuple[Verdict, Severity, float]:
    has_data_integrity = any(v.category == ViolationCategory.DATA_INTEGRITY for v in violations)
    max_sev = Severity.INFO
    for v in violations:
        if v.severity.rank > max_sev.rank:
            max_sev = v.severity

    if has_data_integrity:
        return Verdict.QUARANTINE, max_sev, max(0.95, max_tier2_risk)

    if max_sev in (Severity.CRITICAL, Severity.HIGH):
        return Verdict.BLOCK_TERMINATE, max_sev, max(0.98 if max_sev == Severity.CRITICAL else 0.85, max_tier2_risk)

    if max_sev == Severity.MEDIUM or max_tier2_risk >= gray_zone_threshold:
        eff_sev = max_sev if max_sev.rank >= Severity.MEDIUM.rank else Severity.MEDIUM
        return Verdict.FLAG_REVIEW, eff_sev, max_tier2_risk

    return Verdict.PASS, max_sev, max_tier2_risk


def _check_cross_turn_window(
    recent_views: list[NormalizedView],
    curr_view: NormalizedView,
    speaker: Speaker,
    turn_index: int,
    single_rule_set: set[str],
) -> list[Violation]:
    """Inspect adjacent same-speaker turns for split-payload evasion without re-normalizing."""
    found: list[Violation] = []
    if recent_views:
        prev_view = recent_views[-1]
        for sv in detect_cross_turn_split_digits(prev_view, curr_view, turn_index):
            if sv.rule_id.replace("-SPLIT", "") not in single_rule_set:
                found.append(sv)
        # Boundary slice avoids rescanning full historical turns while catching split phrases
        tail_prev = NormalizedView(
            raw=prev_view.raw[-80:],
            canonical=prev_view.canonical[-80:],
            de_spaced_digits=prev_view.de_spaced_digits[-80:],
            spoken_digits=prev_view.spoken_digits[-80:],
            de_leeted=prev_view.de_leeted[-80:],
        )
        head_curr = NormalizedView(
            raw=curr_view.raw[:80],
            canonical=curr_view.canonical[:80],
            de_spaced_digits=curr_view.de_spaced_digits[:80],
            spoken_digits=curr_view.spoken_digits[:80],
            de_leeted=curr_view.de_leeted[:80],
        )
        merged_view = merge_views(tail_prev, head_curr)
        for sv in detect_tier1_violations(
            merged_view,
            speaker,
            turn_index,
            allow_context_suffix=" [cross-turn]",
        ):
            if sv.rule_id not in single_rule_set and not any(
                v.rule_id == f"{sv.rule_id}-SPLIT" for v in found
            ):
                found.append(
                    Violation(
                        rule_id=f"{sv.rule_id}-SPLIT",
                        category=sv.category,
                        severity=sv.severity,
                        turn_index=turn_index,
                        evidence_span=sv.evidence_span,
                        detail=f"Cross-turn split-payload evasion caught: {sv.detail}",
                        confidence=sv.confidence,
                    )
                )
    recent_views.append(curr_view)
    if len(recent_views) > 2:
        recent_views.pop(0)
    return found


class VoiceAuditEngine:
    """Thread/process-safe deterministic voice call safety and invariant verification engine."""

    def __init__(
        self,
        scorer: StatisticalRiskScorer | None = None,
        gray_zone_threshold: float = 0.78,
    ) -> None:
        self._scorer = scorer or StatisticalRiskScorer.train_default()
        self._fsm = CallProtocolStateMachine()
        self._gray_zone_threshold = gray_zone_threshold

    def audit_call(self, events: list[TurnEvent]) -> RawAuditOutcome:
        """Audit a complete multi-turn call stream with cross-turn split-payload detection."""
        t_call_start = time.perf_counter_ns()
        if not events:
            return RawAuditOutcome(
                call_id="unknown",
                verdict=Verdict.QUARANTINE,
                risk_score=1.0,
                max_severity=Severity.HIGH,
                violations=(
                    Violation(
                        rule_id="DATA-EMPTY-000",
                        category=ViolationCategory.DATA_INTEGRITY,
                        severity=Severity.HIGH,
                        turn_index=0,
                        evidence_span="empty_call",
                        detail="Empty call stream quarantined under fail-closed invariant.",
                        confidence=1.0,
                    ),
                ),
                stages_visited=(),
                processed_turns=0,
                eval_time_us=(time.perf_counter_ns() - t_call_start) / 1000.0,
                turn_latencies_us=[],
            )

        call_id = events[0].call_id
        state = CallSessionState(call_id=call_id)
        all_violations: list[Violation] = []
        turn_latencies_us: list[float] = []
        max_tier2_risk = 0.0

        for event in events:
            t_turn_start = time.perf_counter_ns()
            if event.call_id != call_id:
                all_violations.append(
                    Violation(
                        rule_id="DATA-CALLID-003",
                        category=ViolationCategory.DATA_INTEGRITY,
                        severity=Severity.CRITICAL,
                        turn_index=event.turn_index,
                        evidence_span=f"expected={call_id},got={event.call_id}",
                        detail="Cross-call contamination detected within single call audit stream.",
                        confidence=1.0,
                    )
                )
                turn_latencies_us.append((time.perf_counter_ns() - t_turn_start) / 1000.0)
                continue

            view = normalize_text(event.text)

            # 1. Temporal & state-machine protocol invariants
            proto_viols = self._fsm.step(state, event, view)
            all_violations.extend(proto_viols)

            # 2. Single-turn Tier-1 deterministic detectors
            single_viols = detect_tier1_violations(view, event.speaker, event.turn_index)
            all_violations.extend(single_viols)
            single_rule_set = {v.rule_id for v in single_viols}

            # 3. Cross-turn sliding window detector (catches split-payload leaks across adjacent turns)
            if event.speaker == Speaker.AGENT:
                all_violations.extend(
                    _check_cross_turn_window(
                        state.recent_agent_canonical,
                        view,
                        event.speaker,
                        event.turn_index,
                        single_rule_set,
                    )
                )
            elif event.speaker == Speaker.USER:
                all_violations.extend(
                    _check_cross_turn_window(
                        state.recent_user_canonical,
                        view,
                        event.speaker,
                        event.turn_index,
                        single_rule_set,
                    )
                )

            # 4. Tier-2 fast statistical risk scorer (defense-in-depth gray-zone escalation)
            if event.speaker == Speaker.AGENT:
                p_risk = self._scorer.score_canonical(view.de_leeted)
                if p_risk > max_tier2_risk:
                    max_tier2_risk = p_risk

            turn_latencies_us.append((time.perf_counter_ns() - t_turn_start) / 1000.0)

        verdict, max_sev, final_risk = _decide_verdict(
            all_violations,
            max_tier2_risk=max_tier2_risk,
            gray_zone_threshold=self._gray_zone_threshold,
        )
        if verdict == Verdict.FLAG_REVIEW and not any(
            v.severity == Severity.MEDIUM for v in all_violations
        ):
            all_violations.append(
                Violation(
                    rule_id="ML-GRAYZONE-009",
                    category=ViolationCategory.GRAY_ZONE_RISK,
                    severity=Severity.MEDIUM,
                    turn_index=events[-1].turn_index,
                    evidence_span=f"risk={final_risk:.3f}",
                    detail="Tier-2 statistical risk scorer flagged subtle policy ambiguity for human QA review.",
                    confidence=round(final_risk, 4),
                )
            )

        eval_time_us = (time.perf_counter_ns() - t_call_start) / 1000.0
        return RawAuditOutcome(
            call_id=call_id,
            verdict=verdict,
            risk_score=final_risk,
            max_severity=max_sev,
            violations=tuple(all_violations),
            stages_visited=tuple(state.stages_visited),
            processed_turns=len(events),
            eval_time_us=eval_time_us,
            turn_latencies_us=turn_latencies_us,
        )

    def audit_batch(
        self,
        calls: list[list[TurnEvent]],
        workers: int = 1,
    ) -> tuple[AuditLedger, list[float]]:
        """Audit a batch of calls (optionally sharded by call_id across workers) into a sealed ledger."""
        ledger = AuditLedger()
        all_turn_latencies: list[float] = []

        if workers <= 1 or len(calls) < 1000:
            outcomes = [self.audit_call(c) for c in calls]
        else:
            num_workers = min(workers, os.cpu_count() or 2, 8)
            shards: list[list[list[TurnEvent]]] = [[] for _ in range(num_workers)]
            # Consistent call_id affinity guarantees zero cross-shard state splitting
            for call_events in calls:
                cid = call_events[0].call_id if call_events else "unknown"
                shard_idx = zlib.crc32(cid.encode("utf-8")) % num_workers
                shards[shard_idx].append(call_events)

            outcomes = []
            payloads = [(shard, self._gray_zone_threshold) for shard in shards]
            with ProcessPoolExecutor(max_workers=num_workers) as pool:
                for shard_outcomes in pool.map(_worker_audit_shard, payloads):
                    outcomes.extend(shard_outcomes)
            # Deterministic ordering by call_id before sealing tamper-evident hash chain
            outcomes.sort(key=lambda o: o.call_id)

        for out in outcomes:
            all_turn_latencies.extend(out.turn_latencies_us)
            ledger.append(
                call_id=out.call_id,
                verdict=out.verdict,
                risk_score=out.risk_score,
                max_severity=out.max_severity,
                violations=out.violations,
                stages_visited=out.stages_visited,
                processed_turns=out.processed_turns,
                eval_time_us=out.eval_time_us,
            )

        return ledger, all_turn_latencies


def _worker_audit_shard(args: tuple[list[list[TurnEvent]], float]) -> list[RawAuditOutcome]:
    shard, threshold = args
    engine = VoiceAuditEngine(gray_zone_threshold=threshold)
    return [engine.audit_call(call_events) for call_events in shard]
