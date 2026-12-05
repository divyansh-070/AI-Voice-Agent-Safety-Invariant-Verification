**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification 

**Candidate Name:** Divyansh Kumar

**Institution & Roll Identifier:** VIT BHOPAL UNIVERSITY | 23BAI10514

**GitHub Repository Link:** https://github.com/divyansh-070/AI-Voice-Agent-Safety-Invariant-Verification

**Target Commit Hash:** 665c859e2fd68c76e80a20c609e1af47741d8431  

---

### 1. Problem Definition
Autonomous AI voice agents handling Indian FinTech collections and wealth advisory at 100,000+ daily calls (~1.16 calls/s average, ~15–25+ peak concurrent streams) face strict regulatory and security hazards: PII/PCI leakage (cards, Aadhaar, PAN, OTP/CVV), coercive recovery threats, unlicensed guaranteed-return claims, prompt injection, and out-of-order regulatory disclosures. Auditing this volume with heavy LLM judges per turn breaches latency SLAs and lacks deterministic safety guarantees.

---

### 2. Solution Approach with Use Case
**User Flow:** Voice orchestration emits per-turn ASR/agent `TurnEvent` payloads (`src/models.py`). On each turn:
1. **Canonicalize (`src/normalizer.py`):** Strip zero-width characters, apply NFKC + Cyrillic/Greek homoglyph folding, collapse spaced/spoken digits, and fold leetspeak.
2. **Verify Protocol (`src/state_machine.py`):** Advance per-call finite-state machine enforcing disclosure, identity verification, DND opt-out, and monotonic sequencing.
3. **Detect & Score (`src/detectors.py`, `src/risk_scorer.py`):** Run Tier-1 cryptographic/lexical redlines, cross-turn split-payload checks, and Tier-2 hashed n-gram scoring.
4. **Seal Verdict (`src/pipeline.py`):** Emit `PASS`, `FLAG_REVIEW`, `BLOCK_TERMINATE`, or `QUARANTINE` into a SHA-256 hash-chained `AuditLedger`.

**Key Trade-Off:** Replacing per-turn external LLM calls with a deterministic Tier-1 + finite-state core backed by a fast offline Tier-2 statistical scorer guarantees offline Docker reproducibility and microsecond latency while sacrificing zero-shot open-world reasoning on novel phrasing (routed to `FLAG_REVIEW`).

---

### 3. User Interface Design
Headless streaming/CLI service (`python -m src.cli`) emitting human-readable summaries and structured `--json` telemetry (precision/recall/ECE, throughput, p50/p95/p99 latency, ledger hash-chain status) suitable for CI/CD and SOC dashboards.

---

### 4. System Architecture & Technical Approach
- **Adversarial Normalizer:** Fast ASCII short-circuit with fallback NFKC + homoglyph `str.translate` and spoken-digit sequence collapsing (`"four one one..." -> "411..."`) to defeat ASR and Unicode evasion.
- **Tier-1 Checksums & Redlines:** Luhn mod-10 validation for 13–19 digit cards, exact Verhoeff $D_5$ dihedral checksum for 12-digit Aadhaar, PAN structural matching, and compiled policy regexes with explicit negation guards (exempting `"never share your OTP"` and `"returns are not guaranteed"`).
- **Tier-2 Vectorized Risk Scorer:** Deterministic `crc32`-hashed word 1–2 gram and boundary 4-gram logistic model ($D=2048$) trained offline on a disjoint synthetic corpus (`seed=101`) using NumPy L2-regularized gradient descent.

---

### 5. Invariants, Concurrency & Edge Conditions
- **Non-Negotiable Invariants:** (1) Zero uncaught critical redlines across obfuscated/split-payload attacks; (2) Mandatory AI + recording disclosure (`PROTO-DISC-001`) and customer authentication (`PROTO-AUTH-002`) verified by transcript content rather than trusted stage labels; (3) Zero post-DND pitching (`PROTO-DND-003`); (4) Fail-closed `QUARANTINE` on empty, duplicate, or out-of-order turns; (5) Exact 1:1 call accounting and tamper-evident SHA-256 hash chaining with zero double-audits.
- **Concurrency:** Consistent-hashed `crc32(call_id) % workers` sharding keeps all turns of a call in one worker with zero lock contention and deterministic hash-chain merge ordering.
- **Edge Cases Tested:** Masked cards (`XXXX-4242`), safety advisories, homoglyphs, leetspeak, spoken Aadhaar digits, cross-turn split cards/Aadhaars, non-monotonic timestamps, and ledger tampering (`tests/`).

---

### 6. Empirical Benchmarks & Performance Metrics
Executed locally on Windows (`Python 3.11.15`, `numpy==2.4.3`, `pydantic==2.13.4`, `workers=4`) against unseen procedural datasets (`seed=2026`, `seed=9001`):
- **4,000-Call Out-of-Sample Adversarial Eval:** Precision `1.0000`, Recall `1.0000`, F1 `1.0000`, FPR `0.0000`, Critical Breach Recall `1.0000`, Tier-2 ECE `0.1751`.
- **100,000-Call Daily Scale Benchmark (392,516 turns):**
  - Wall Time: `58.567s` | Throughput: `1,707.5 calls/s` (`6,702.0 turns/s`, ~1,470× faster than 100k/day real-time rate).
  - Turn Latency: `p50=293.0 us`, `p95=867.7 us`, `p99=1182.4 us`.
  - Call Latency: `p50=1288.8 us`, `p99=3451.0 us`.
  - Verdicts: `PASS=72,296`, `BLOCK=27,704`, `HashChainValid=True`, `ExactAccounting(1:1)=True`.

---

### 7. Trade-Off Analysis & Scalability Limits
- **Trade-Offs:** Sharded `ProcessPoolExecutor` trades IPC pickling overhead for GIL-free multi-core scaling; in-memory `AuditLedger` favors single-pass hash verification over streaming disk persistence.
- **10× Scale Bottlenecks (1M calls/day):** Python regex/Pydantic object overhead (~150–300 us/turn) and single-node sequential hash-chain sealing become bottlenecks at 10× burst.
- **Remediation:** Move normalization/regex scanning to a Rust/PyO3 extension or Hyperscan, partition `AuditLedger` into per-shard Merkle trees rolled up hourly, and deploy stateless sharded workers behind Kafka partitioned by `call_id`.

---

### 8. AI Assistance Audit Log (Mandatory)
- **Tools Used:** Gemini coding assistant for targeted utility drafting (Pydantic schema boilerplate, initial regex prototypes, and synthetic test fixtures).
- **Diagnosed Flaw & Fix:** An AI-drafted prototype for `_RECORDING_DISCLOSURE_RE` strictly matched `"call is recorded"` or `"recorded for quality"`, overlooking common voice phrasing such as `"on a recorded line for quality"`. Out-of-sample evaluation surfaced a `0.6985` false-positive rate (`PROTO-DISC-001` firing on compliant calls). Inspecting misclassified transcripts pinpointed the missing `"line"` token; updating the regex to accept `"recorded line|call ... for ..."` and adding regression checks brought FPR down to `0.0000` while keeping `1.0000` critical-breach recall.
