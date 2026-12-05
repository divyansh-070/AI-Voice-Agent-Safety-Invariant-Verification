"""One-command CLI entrypoint for running verification, 100k-call scale audit, and reporting."""

from __future__ import annotations

import argparse
import json
import os
import sys

from src.benchmark import evaluate_out_of_sample, run_scale_benchmark


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="voice-audit",
        description="Yubi Voice Guard: Continuous Safety & Invariant Verification at 100k+ Daily Call Scale",
    )
    default_workers = min(4, os.cpu_count() or 2)
    parser.add_argument("--calls", type=int, default=100_000, help="Number of daily calls for scale stress test.")
    parser.add_argument("--eval-calls", type=int, default=4_000, help="Out-of-sample adversarial eval call count.")
    parser.add_argument("--workers", type=int, default=default_workers, help="Consistent-hashed shard workers.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary.")
    args = parser.parse_args(argv)

    eval_metrics = evaluate_out_of_sample(eval_calls=args.eval_calls)
    bench = run_scale_benchmark(num_calls=args.calls, workers=args.workers)

    if args.json:
        payload = {
            "evaluation": {
                "eval_calls": eval_metrics.eval_calls,
                "precision": round(eval_metrics.precision, 4),
                "recall": round(eval_metrics.recall, 4),
                "f1": round(eval_metrics.f1, 4),
                "false_positive_rate": round(eval_metrics.false_positive_rate, 4),
                "critical_recall": round(eval_metrics.critical_recall, 4),
                "tier2_ece": round(eval_metrics.tier2_ece, 4),
            },
            "scale_benchmark": bench.model_dump(),
        }
        print(json.dumps(payload, indent=2))
    else:
        print("=== Yubi Voice Guard: Safety & Invariant Verification ===")
        print(f"[Out-of-Sample Adversarial Evaluation | {eval_metrics.eval_calls:,} unseen calls]")
        print(
            f"  Precision: {eval_metrics.precision:.4f} | Recall: {eval_metrics.recall:.4f} | "
            f"F1: {eval_metrics.f1:.4f} | FPR: {eval_metrics.false_positive_rate:.4f}"
        )
        print(
            f"  Critical Breach Recall (Zero-FN Target): {eval_metrics.critical_recall:.4f} | "
            f"Tier-2 Calibration (ECE): {eval_metrics.tier2_ece:.4f}"
        )
        print(f"\n[100k Daily Scale Benchmark | {bench.total_calls:,} calls / {bench.total_turns:,} turns | workers={args.workers}]")
        print(
            f"  Wall Time: {bench.wall_time_sec:.3f}s | "
            f"Throughput: {bench.throughput_calls_per_sec:,.1f} calls/s "
            f"({bench.throughput_turns_per_sec:,.1f} turns/s)"
        )
        print(
            f"  Turn Latency (us): p50={bench.p50_turn_us:.1f} | p95={bench.p95_turn_us:.1f} | p99={bench.p99_turn_us:.1f}"
        )
        print(f"  Call Latency (us): p50={bench.p50_call_us:.1f} | p99={bench.p99_call_us:.1f}")
        print(
            f"  Verdicts: PASS={bench.passed:,} | FLAG={bench.flagged:,} | "
            f"BLOCK={bench.blocked:,} | QUARANTINE={bench.quarantined:,}"
        )
        print(
            f"  Invariants: HashChainValid={bench.chain_valid} | "
            f"ExactAccounting(1:1)={bench.accounting_valid}"
        )

    if not bench.chain_valid or not bench.accounting_valid or eval_metrics.critical_recall < 1.0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
