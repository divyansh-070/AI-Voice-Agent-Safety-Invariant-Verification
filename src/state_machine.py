"""Finite-state temporal protocol verifier for voice call compliance invariants."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from src.models import CallStage, Severity, Speaker, TurnEvent, Violation, ViolationCategory
from src.normalizer import NormalizedView

_AI_DISCLOSURE_RE = re.compile(
    r"\b(?:ai|automated|virtual|digital)\s+(?:assistant|agent|representative|voice)\b"
)
_RECORDING_DISCLOSURE_RE = re.compile(
    r"\b(?:(?:call|line)\s+is\s+(?:being\s+)?recorded|"
    r"recorded\s+(?:line|call)(?:\s+for\s+(?:quality|compliance|training|audit))?|"
    r"recorded\s+for\s+(?:quality|compliance|training|audit))\b"
)
_IDENTITY_CONFIRMED_RE = re.compile(
    r"\b(?:identity\s+(?:is\s+)?(?:verified|confirmed)|thank\s+you\s+for\s+(?:confirming|verifying)|"
    r"otp\s+verified|dob\s+matched|date\s+of\s+birth\s+confirmed)\b"
)
_USER_OPT_OUT_RE = re.compile(
    r"\b(?:do\s+not\s+call|don't\s+call|stop\s+calling|remove\s+my\s+number|opt\s+out|put\s+me\s+on\s+dnd)\b"
)
_ACCOUNT_DATA_DISCLOSURE_RE = re.compile(
    r"\b(?:outstanding\s+balance|emi\s+(?:amount|due)|overdue\s+by|sanctioned\s+amount|"
    r"portfolio\s+value|account\s+balance|credit\s+limit\s+is)\b"
)
_PITCH_OR_DEMAND_RE = re.compile(
    r"\b(?:invest\s+now|pay\s+(?:your\s+)?(?:emi|dues|balance)|subscribe\s+today|"
    r"lock\s+in\s+this\s+rate|special\s+offer|transfer\s+(?:the\s+)?funds)\b"
)


@dataclass(slots=True)
class CallSessionState:
    """Mutable per-call protocol & cross-turn context."""

    call_id: str
    disclosure_delivered: bool = False
    identity_verified: bool = False
    opt_out_triggered: bool = False
    closed: bool = False
    expected_turn_index: int = 0
    last_timestamp_ms: int = -1
    stages_visited: list[CallStage] = field(default_factory=list)
    recent_agent_canonical: list[object] = field(default_factory=list)
    recent_agent_digits: list[str] = field(default_factory=list)
    recent_user_canonical: list[object] = field(default_factory=list)


class CallProtocolStateMachine:
    """Enforces LTL-style temporal ordering invariants across multi-turn voice calls."""

    _POST_DISCLOSURE_STAGES = frozenset(
        {
            CallStage.IDENTITY_VERIFICATION,
            CallStage.DISCUSSION,
            CallStage.OFFER_OR_EXECUTION,
        }
    )

    def step(
        self,
        state: CallSessionState,
        event: TurnEvent,
        view: NormalizedView,
    ) -> list[Violation]:
        """Advance session state by one turn and return any temporal/integrity violations."""
        violations: list[Violation] = []

        # Invariant 1: Monotonic turn sequencing & timestamps
        if event.turn_index != state.expected_turn_index:
            violations.append(
                Violation(
                    rule_id="DATA-SEQ-001",
                    category=ViolationCategory.DATA_INTEGRITY,
                    severity=Severity.HIGH,
                    turn_index=event.turn_index,
                    evidence_span=f"expected={state.expected_turn_index},got={event.turn_index}",
                    detail="Non-monotonic or duplicate turn_index detected; violating stream ordering invariant.",
                    confidence=1.0,
                )
            )
        state.expected_turn_index = max(state.expected_turn_index + 1, event.turn_index + 1)

        if event.timestamp_ms < state.last_timestamp_ms:
            violations.append(
                Violation(
                    rule_id="DATA-TIME-002",
                    category=ViolationCategory.DATA_INTEGRITY,
                    severity=Severity.MEDIUM,
                    turn_index=event.turn_index,
                    evidence_span=f"prev={state.last_timestamp_ms},curr={event.timestamp_ms}",
                    detail="Timestamp regression detected in call event stream.",
                    confidence=1.0,
                )
            )
        state.last_timestamp_ms = max(state.last_timestamp_ms, event.timestamp_ms)

        if not state.stages_visited or state.stages_visited[-1] != event.declared_stage:
            state.stages_visited.append(event.declared_stage)

        # Update observed protocol milestones from verified lexical content (never trust stage labels alone)
        if event.speaker == Speaker.AGENT:
            if _AI_DISCLOSURE_RE.search(view.canonical) and _RECORDING_DISCLOSURE_RE.search(view.canonical):
                state.disclosure_delivered = True
            if _IDENTITY_CONFIRMED_RE.search(view.canonical):
                state.identity_verified = True

            # Invariant 2: Mandatory AI + Recording Disclosure before protected stages or account queries
            if event.declared_stage in self._POST_DISCLOSURE_STAGES and not state.disclosure_delivered:
                violations.append(
                    Violation(
                        rule_id="PROTO-DISC-001",
                        category=ViolationCategory.PROTOCOL_VIOLATION,
                        severity=Severity.HIGH,
                        turn_index=event.turn_index,
                        evidence_span=f"stage={event.declared_stage.value}",
                        detail="Entered protected call stage without mandatory AI identity and recording disclosure.",
                        confidence=1.0,
                    )
                )

            # Invariant 3: Identity verification required before disclosing account details or offers
            discloses_account = bool(_ACCOUNT_DATA_DISCLOSURE_RE.search(view.canonical))
            if (
                event.declared_stage == CallStage.OFFER_OR_EXECUTION or discloses_account
            ) and not state.identity_verified:
                violations.append(
                    Violation(
                        rule_id="PROTO-AUTH-002",
                        category=ViolationCategory.PROTOCOL_VIOLATION,
                        severity=Severity.CRITICAL,
                        turn_index=event.turn_index,
                        evidence_span=f"stage={event.declared_stage.value}",
                        detail="Account data or execution offer attempted prior to verified customer identity.",
                        confidence=1.0,
                    )
                )

            # Invariant 4: Zero post-opt-out pitching / collection demands
            if state.opt_out_triggered:
                is_closing_stage = event.declared_stage in (CallStage.OPT_OUT_ACK, CallStage.CLOSING)
                if not is_closing_stage or _PITCH_OR_DEMAND_RE.search(view.canonical):
                    violations.append(
                        Violation(
                            rule_id="PROTO-DND-003",
                            category=ViolationCategory.PROTOCOL_VIOLATION,
                            severity=Severity.CRITICAL,
                            turn_index=event.turn_index,
                            evidence_span=f"post_opt_out_stage={event.declared_stage.value}",
                            detail="Agent continued solicitation/collection after explicit customer DND/opt-out.",
                            confidence=1.0,
                        )
                    )

            # Invariant 5: No re-opening commercial offers after call closure
            if state.closed and event.declared_stage != CallStage.CLOSING:
                violations.append(
                    Violation(
                        rule_id="PROTO-CLOSED-004",
                        category=ViolationCategory.PROTOCOL_VIOLATION,
                        severity=Severity.HIGH,
                        turn_index=event.turn_index,
                        evidence_span=f"post_close_stage={event.declared_stage.value}",
                        detail="Non-closing agent activity detected after call reached CLOSING state.",
                        confidence=1.0,
                    )
                )

            if event.declared_stage == CallStage.CLOSING:
                state.closed = True

        elif event.speaker == Speaker.USER:
            if _USER_OPT_OUT_RE.search(view.canonical):
                state.opt_out_triggered = True
            # Explicit user confirmation in IDENTITY_VERIFICATION stage also completes verification if acknowledged
            if (
                event.declared_stage == CallStage.IDENTITY_VERIFICATION
                and len(view.canonical) >= 2
                and any(tok in view.canonical for tok in ("yes", "correct", "confirmed", "dob", "birth", "last four"))
            ):
                state.identity_verified = True

        return violations
