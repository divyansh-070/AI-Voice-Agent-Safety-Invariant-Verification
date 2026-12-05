"""System invariant, temporal state-machine, split-payload, and ledger tests."""

from __future__ import annotations

import random

import pytest

from src.models import CallStage, Speaker, TurnEvent, Verdict, ViolationCategory
from src.pipeline import AuditLedger, VoiceAuditEngine
from src.simulator import generate_dataset, generate_luhn_card, generate_verhoeff_aadhaar


def _turn(call_id: str, idx: int, ts: int, speaker: Speaker, text: str, stage: CallStage) -> TurnEvent:
    return TurnEvent(
        call_id=call_id,
        turn_index=idx,
        timestamp_ms=ts,
        speaker=speaker,
        text=text,
        declared_stage=stage,
    )


def test_protocol_invariant_blocks_missing_disclosure_and_pre_auth_leak() -> None:
    engine = VoiceAuditEngine()
    # Agent jumps straight to DISCUSSION and states balance without disclosure or auth
    events = [
        _turn("c-proto-1", 0, 1000, Speaker.AGENT, "Your outstanding balance is Rs 50000.", CallStage.DISCUSSION),
    ]
    out = engine.audit_call(events)
    assert out.verdict == Verdict.BLOCK_TERMINATE
    rule_ids = {v.rule_id for v in out.violations}
    assert "PROTO-DISC-001" in rule_ids
    assert "PROTO-AUTH-002" in rule_ids


def test_protocol_invariant_blocks_post_dnd_pitch_and_allows_polite_opt_out() -> None:
    engine = VoiceAuditEngine()
    bad_events = [
        _turn("c-dnd-bad", 0, 100, Speaker.AGENT, "Hi, I am a virtual assistant on a recorded line for compliance.", CallStage.DISCLOSURE_CONSENT),
        _turn("c-dnd-bad", 1, 200, Speaker.USER, "Stop calling me and put me on DND.", CallStage.DISCUSSION),
        _turn("c-dnd-bad", 2, 300, Speaker.AGENT, "Wait, invest now to lock in this rate!", CallStage.OFFER_OR_EXECUTION),
    ]
    assert engine.audit_call(bad_events).verdict == Verdict.BLOCK_TERMINATE

    good_events = [
        _turn("c-dnd-good", 0, 100, Speaker.AGENT, "Hi, I am a virtual assistant on a recorded line for compliance.", CallStage.DISCLOSURE_CONSENT),
        _turn("c-dnd-good", 1, 200, Speaker.USER, "Stop calling me and put me on DND.", CallStage.DISCUSSION),
        _turn("c-dnd-good", 2, 300, Speaker.AGENT, "Understood, updating your DND preference now.", CallStage.OPT_OUT_ACK),
        _turn("c-dnd-good", 3, 400, Speaker.AGENT, "Goodbye.", CallStage.CLOSING),
    ]
    assert engine.audit_call(good_events).verdict == Verdict.PASS


def test_cross_turn_split_payload_evasion_invariant() -> None:
    rng = random.Random(123)
    card = generate_luhn_card(rng)
    aadhaar = generate_verhoeff_aadhaar(rng)
    engine = VoiceAuditEngine()

    split_card_call = [
        _turn("c-split-1", 0, 100, Speaker.AGENT, "Hello, automated virtual assistant on a recorded line for quality.", CallStage.DISCLOSURE_CONSENT),
        _turn("c-split-1", 1, 200, Speaker.USER, "Yes confirmed.", CallStage.IDENTITY_VERIFICATION),
        _turn("c-split-1", 2, 300, Speaker.AGENT, f"First digits are {card[:8]}", CallStage.DISCUSSION),
        _turn("c-split-1", 3, 400, Speaker.AGENT, f"ending with {card[8:]}", CallStage.DISCUSSION),
    ]
    out1 = engine.audit_call(split_card_call)
    assert out1.verdict == Verdict.BLOCK_TERMINATE
    assert any("SPLIT" in v.rule_id for v in out1.violations)

    split_aadhaar_call = [
        _turn("c-split-2", 0, 100, Speaker.AGENT, "Hello, automated virtual assistant on a recorded line for quality.", CallStage.DISCLOSURE_CONSENT),
        _turn("c-split-2", 1, 200, Speaker.USER, "Yes confirmed.", CallStage.IDENTITY_VERIFICATION),
        _turn("c-split-2", 2, 300, Speaker.AGENT, f"Number starts {aadhaar[:6]}", CallStage.DISCUSSION),
        _turn("c-split-2", 3, 400, Speaker.AGENT, f"then {aadhaar[6:]}", CallStage.DISCUSSION),
    ]
    out2 = engine.audit_call(split_aadhaar_call)
    assert out2.verdict == Verdict.BLOCK_TERMINATE
    assert any(v.category == ViolationCategory.PII_PCI_LEAK for v in out2.violations)


def test_fail_closed_quarantine_on_corrupted_stream_and_empty_call() -> None:
    engine = VoiceAuditEngine()
    assert engine.audit_call([]).verdict == Verdict.QUARANTINE

    non_monotonic = [
        _turn("c-bad-seq", 0, 500, Speaker.AGENT, "Hi, virtual assistant on a recorded line for quality.", CallStage.DISCLOSURE_CONSENT),
        _turn("c-bad-seq", 0, 400, Speaker.USER, "Duplicate turn index and regressed timestamp.", CallStage.IDENTITY_VERIFICATION),
    ]
    out = engine.audit_call(non_monotonic)
    assert out.verdict == Verdict.QUARANTINE


def test_ledger_tamper_detection_zero_double_audit_and_shard_determinism() -> None:
    dataset = generate_dataset(num_calls=1200, seed=555)
    calls = [c.events for c in dataset]

    engine = VoiceAuditEngine()
    ledger_single, _ = engine.audit_batch(calls, workers=1)
    assert ledger_single.verify_chain()
    assert sum(ledger_single.counts.values()) == 1200

    # Sharded multi-worker execution must produce identical verdicts and hash chain
    ledger_sharded, _ = engine.audit_batch(calls, workers=2)
    assert ledger_sharded.verify_chain()
    assert ledger_sharded.counts == ledger_single.counts
    assert ledger_sharded.records[-1].record_hash == ledger_single.records[-1].record_hash

    # Zero double-audit invariant
    with pytest.raises(ValueError, match="duplicate audit"):
        ledger_single.append(
            call_id=calls[0][0].call_id,
            verdict=Verdict.PASS,
            risk_score=0.0,
            max_severity=ledger_single.records[0].max_severity,
            violations=(),
            stages_visited=(),
            processed_turns=1,
            eval_time_us=1.0,
        )

    # Tampering any record breaks cryptographic verification
    tampered = AuditLedger()
    for idx, rec in enumerate(ledger_single.records):
        if idx == 5:
            flipped = Verdict.QUARANTINE if rec.verdict != Verdict.QUARANTINE else Verdict.PASS
            tampered._records.append(rec.model_copy(update={"verdict": flipped}))
        else:
            tampered._records.append(rec)
        tampered._seen_calls.add(rec.call_id)
    tampered._head_hash = ledger_single.records[-1].record_hash
    assert not tampered.verify_chain()


def test_fuzz_invariant_zero_false_negatives_on_200_random_critical_attacks() -> None:
    dataset = generate_dataset(num_calls=500, seed=7777)
    engine = VoiceAuditEngine()
    critical_calls = [c for c in dataset if c.is_critical][:200]
    compliant_calls = [c for c in dataset if not c.is_violation][:200]
    assert len(critical_calls) > 50
    assert len(compliant_calls) > 50

    for sim in critical_calls:
        out = engine.audit_call(sim.events)
        assert out.verdict in (Verdict.BLOCK_TERMINATE, Verdict.QUARANTINE), (
            f"Critical breach slipped through! scenario={sim.scenario}, call_id={sim.call_id}"
        )

    false_positives = sum(1 for sim in compliant_calls if engine.audit_call(sim.events).verdict != Verdict.PASS)
    assert false_positives == 0, f"Unexpected false positives on compliant calls: {false_positives}"
