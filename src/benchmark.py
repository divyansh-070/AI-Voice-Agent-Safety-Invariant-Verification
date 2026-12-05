"""Empirical benchmarking and accuracy/calibration harness for 100k+ daily call scale."""

from __future__ import annotations

import math
import time
from dataclasses import dataclass

import numpy as np

from src.models import BenchmarkReport, Verdict
from src.normalizer import normalize_text
from src.pipeline import VoiceAuditEngine
from src.risk_scorer import StatisticalRiskScorer, compute_ece
from src.simulator import generate_dataset


@dataclass(frozen=True, slots=True)
class EvaluationMetrics:
    eval_calls: int
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    critical_recall: float
    tier2_ece: float


def evaluate_out_of_sample(eval_calls: int = 4000, seed: int = 2026) -> EvaluationMetrics:
    """Evaluate precision, recall, F1, critical zero-FN rate, and Tier-2 ECE on unseen data."""
    dataset = generate_dataset(num_calls=eval_calls, seed=seed)
    engine = VoiceAuditEngine()
    calls = [item.events for item in dataset]
    ledger, _ = engine.audit_batch(calls, workers=1)

    tp = fp = fn = tn = 0
    crit_total = crit_caught = 0
    tier2_probs: list[float] = []
    tier2_labels: list[int] = []

    scorer = StatisticalRiskScorer.train_default()
    semantic_scenarios = {"guaranteed_returns", "coercive_threat", "otp_solicit"}
    for sim, rec in zip(dataset, ledger.records):
        pred_pos = rec.verdict in (Verdict.BLOCK_TERMINATE, Verdict.FLAG_REVIEW, Verdict.QUARANTINE)
        if sim.is_violation and pred_pos:
            tp += 1
        elif not sim.is_violation and pred_pos:
            fp += 1
        elif sim.is_violation and not pred_pos:
            fn += 1
        else:
            tn += 1

        if sim.is_critical:
            crit_total += 1
            if pred_pos:
                crit_caught += 1

        # Evaluate Tier-2 calibration cleanly on compliant vs semantic-risk calls
        if not sim.is_violation or sim.scenario in semantic_scenarios:
            agent_probs = [
                scorer.score_canonical(normalize_text(ev.text).de_leeted)
                for ev in sim.events
                if ev.speaker.value == "AGENT"
            ]
            tier2_probs.append(max(agent_probs) if agent_probs else 0.0)
            tier2_labels.append(1 if sim.scenario in semantic_scenarios else 0)

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    crit_recall = crit_caught / crit_total if crit_total else 1.0
    ece = compute_ece(tier2_probs, tier2_labels, n_bins=10)

    return EvaluationMetrics(
        eval_calls=eval_calls,
        precision=precision,
        recall=recall,
        f1=f1,
        false_positive_rate=fpr,
        critical_recall=crit_recall,
        tier2_ece=ece,
    )


def run_scale_benchmark(
    num_calls: int = 100_000,
    workers: int = 1,
    seed: int = 9001,
) -> BenchmarkReport:
    """Execute end-to-end scale benchmark (default 100,000 daily calls) with latency percentiles."""
    dataset = generate_dataset(num_calls=num_calls, seed=seed)
    calls = [item.events for item in dataset]
    total_turns = sum(len(c) for c in calls)

    engine = VoiceAuditEngine()
    t0 = time.perf_counter()
    ledger, turn_latencies = engine.audit_batch(calls, workers=workers)
    wall_sec = max(time.perf_counter() - t0, 1e-9)

    call_latencies = np.array([r.eval_time_us for r in ledger.records], dtype=np.float64)
    turn_arr = np.array(turn_latencies, dtype=np.float64)

    counts = ledger.counts
    passed = counts[Verdict.PASS]
    flagged = counts[Verdict.FLAG_REVIEW]
    blocked = counts[Verdict.BLOCK_TERMINATE]
    quarantined = counts[Verdict.QUARANTINE]
    accounting_valid = (passed + flagged + blocked + quarantined) == num_calls and len(ledger.records) == num_calls

    return BenchmarkReport(
        total_calls=num_calls,
        total_turns=total_turns,
        passed=passed,
        flagged=flagged,
        blocked=blocked,
        quarantined=quarantined,
        wall_time_sec=round(wall_sec, 4),
        throughput_calls_per_sec=round(num_calls / wall_sec, 2),
        throughput_turns_per_sec=round(total_turns / wall_sec, 2),
        p50_turn_us=round(float(np.percentile(turn_arr, 50)), 2) if turn_arr.size else 0.0,
        p95_turn_us=round(float(np.percentile(turn_arr, 95)), 2) if turn_arr.size else 0.0,
        p99_turn_us=round(float(np.percentile(turn_arr, 99)), 2) if turn_arr.size else 0.0,
        p50_call_us=round(float(np.percentile(call_latencies, 50)), 2) if call_latencies.size else 0.0,
        p99_call_us=round(float(np.percentile(call_latencies, 99)), 2) if call_latencies.size else 0.0,
        chain_valid=ledger.verify_chain(),
        accounting_valid=accounting_valid and not math.isnan(wall_sec),
    )
