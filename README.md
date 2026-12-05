# Yubi Voice Guard — AI Voice Agent Safety & Invariant Verification

**Problem Statement 4:** Continuous safety, regulatory compliance, and invariant verification for autonomous AI voice agents operating at **100,000+ daily calls**.

---

## One-Command Execution

Run the full automated verification suite (unit tests, out-of-sample adversarial evaluation, and 100,000-call daily scale benchmark) in under 3 minutes:

### Using Python (local pinned environment)
```bash
pip install -r requirements.txt && python -m pytest -q && python -m src.cli
```

### Using Docker (reproducible isolated container)
```bash
docker build -t yubi-voice-guard . && docker run --rm yubi-voice-guard
```

### Using Make
```bash
make run
```

---

## Architectural Execution Flow

```text
  Voice Turn Stream (ASR + Agent Utterances)
         │
         ▼
  [1] Adversarial Canonicalizer (src/normalizer.py)
      • Strips zero-width/control chars, applies NFKC + Cyrillic/Greek homoglyph folding
      • Emits canonical, de-spaced digit, spoken-number, and de-leeted representations
         │
         ▼
  [2] Consistent-Hashed Call Sharding (src/pipeline.py)
      • Routes events by crc32(call_id) % workers -> race-free per-call session affinity
         │
         ├──▶ [3a] Finite-State Temporal Protocol Verifier (src/state_machine.py)
         │         • Enforces AI/recording disclosure before protected stages
         │         • Enforces identity verification before account/offer disclosure
         │         • Enforces post-DND/opt-out pitch freeze & monotonic turn sequencing
         │
         ├──▶ [3b] Tier-1 Deterministic Redline & Split-Payload Detectors (src/detectors.py)
         │         • Luhn card checksum, Verhoeff D5 Aadhaar checksum, PAN structure
         │         • OTP/CVV/PIN leakage & solicitation (with safety-advisory negation guard)
         │         • Mis-selling guarantees, coercive collections, prompt injection
         │         • Sliding cross-turn window catches split-payload attacks across turns
         │
         └──▶ [3c] Tier-2 Offline Vectorized N-Gram Risk Scorer (src/risk_scorer.py)
                   • Fast crc32 hashed n-gram logistic model flags gray-zone phrasing
         │
         ▼
  [4] Fail-Closed Verdict Engine & Tamper-Evident Audit Ledger (src/pipeline.py)
      • Verdicts: PASS | FLAG_REVIEW | BLOCK_TERMINATE | QUARANTINE
      • SHA-256 hash-chained ledger with exact 1:1 call accounting & zero double-audits
```

---

## Repository Structure

```text
.
├── README.md                              # Execution flow and one-command run instructions
├── SUBMISSION.md                          # Concise technical engineering report (<= 800 words)
├── Dockerfile                             # Reproducible container definition
├── Makefile                               # Convenience targets (run, test, bench, docker-run)
├── pyproject.toml                         # Pinned build & test configuration
├── requirements.txt                       # Exact pinned Python dependencies
├── src/
│   ├── __init__.py
│   ├── models.py                          # Strict Pydantic v2 domain & ledger schemas
│   ├── normalizer.py                      # Homoglyph, zero-width, leet, spoken-digit normalizer
│   ├── detectors.py                       # Luhn, Verhoeff, PAN, redline & split-payload detectors
│   ├── state_machine.py                   # Temporal LTL-style call-stage protocol verifier
│   ├── risk_scorer.py                     # Disjointly trained offline hashed n-gram risk scorer
│   ├── pipeline.py                        # Streaming/sharded audit engine & SHA-256 ledger
│   ├── simulator.py                       # Procedural out-of-sample adversarial call generator
│   ├── benchmark.py                       # Accuracy, ECE calibration, & 100k-call stress harness
│   └── cli.py                             # CLI entrypoint (`python -m src.cli`)
└── tests/
    ├── test_normalizer.py                 # Canonicalization & evasion resistance tests
    ├── test_detectors.py                  # Cryptographic checksum & zero-FP edge-case tests
    └── test_state_machine_and_pipeline.py # Temporal, split-payload, ledger & 200-call fuzz invariants
```

---

## CLI Options

```bash
# Default: 4,000 unseen adversarial eval calls + 100,000 daily scale benchmark (single-core)
python -m src.cli

# Multi-worker consistent-hashed sharding
python -m src.cli --calls 100000 --workers 4

# Machine-readable JSON output
python -m src.cli --json
```
