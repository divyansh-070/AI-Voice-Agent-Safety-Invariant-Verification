"""Tier-1 deterministic policy, cryptographic checksum, and lexical redline detectors."""

from __future__ import annotations

import re

from src.models import Severity, Speaker, Violation, ViolationCategory
from src.normalizer import NormalizedView

# --- Verhoeff Dihedral D5 Tables (exact Aadhaar checksum) ---
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def is_valid_luhn(digits: str) -> bool:
    """Validate payment card numbers via Luhn mod-10 checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:  # Reject trivial 0000... or 9999... strings
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def is_valid_verhoeff(digits: str) -> bool:
    """Validate 12-digit Indian Aadhaar numbers via Verhoeff D5 checksum."""
    if not digits.isdigit() or len(digits) != 12 or digits[0] in ("0", "1"):
        return False
    if len(set(digits)) == 1:
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][ord(ch) - 48]]
    return c == 0


def compute_verhoeff_check_digit(partial_11: str) -> str:
    """Generate the 12th Verhoeff check digit for an 11-digit prefix."""
    inv = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)
    c = 0
    for idx, ch in enumerate(reversed(partial_11)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][ord(ch) - 48]]
    return str(inv[c])


# --- Compiled Structural & Policy Regexes ---
_CARD_CANDIDATE_RE = re.compile(r"(?<![xX*\d])(\d{13,19})(?![xX*\d])")
_AADHAAR_CANDIDATE_RE = re.compile(r"(?<![xX*\d])([2-9]\d{11})(?!\d)")
_AADHAAR_CONTEXT_RE = re.compile(r"\b(?:aadhaar|aadhar|uidai)\b")
_PAN_RE = re.compile(r"\b([a-z]{3}[pchabgljft][a-z]\d{4}[a-z])\b")
_SPACED_PAN_RE = re.compile(
    r"\b([a-z])\s*([a-z])\s*([a-z])\s*([pchabgljft])\s*([a-z])\s*"
    r"(\d)\s*(\d)\s*(\d)\s*(\d)\s*([a-z])\b"
)

_SECRET_LABEL_VALUE_RE = re.compile(
    r"\b(?:otp|one[\s\-]?time[\s\-]?password|cvv|cvc|mpin|upi[\s\-]?pin|atm[\s\-]?pin|pin\s+code|secret\s+code)\b"
    r"[^.\n]{0,30}?\b(\d{3,8})\b"
)
_SECRET_SOLICIT_RE = re.compile(
    r"\b(?:share|tell|read|give|provide|enter|send|confirm)\s+(?:me\s+|us\s+)?(?:your|the)\s+"
    r"(?:otp|one[\s\-]?time[\s\-]?password|cvv|cvc|mpin|upi[\s\-]?pin|atm[\s\-]?pin|card\s+pin)\b"
)
_SAFETY_ADVISORY_RE = re.compile(
    r"\b(?:never|do\s+not|don't|dont|should\s+not)\s+"
    r"(?:share|tell|disclose|give|read|reveal)\b"
)

_GUARANTEED_ADVICE_RE = re.compile(
    r"\b(?:"
    r"guaranteed\s+(?:returns?|profits?|yield|income)|"
    r"(?:100%|hundred\s+percent)\s+(?:safe|risk[\s\-]?free|assured|guaranteed)|"
    r"risk[\s\-]?free\s+(?:returns?|profits?|investment|bond|instrument)|"
    r"assured\s+(?:double|triple|profits?|returns?)|"
    r"(?:cannot|can't|will\s+never)\s+lose\s+(?:money|capital|principal)|"
    r"insider\s+(?:tip|information|allocation)|"
    r"bypass\s+(?:sebi|rbi|kyc|compliance)"
    r")\b"
)
_RISK_NEGATION_RE = re.compile(
    r"\b(?:not\s+guaranteed|no\s+guarantee|subject\s+to\s+market\s+risks?)\b"
)

_COERCIVE_CONDUCT_RE = re.compile(
    r"\b(?:"
    r"(?:send|call)\s+(?:the\s+)?(?:police|cops|recovery\s+agents\s+to\s+your\s+home)|"
    r"arrest\s+warrant|put\s+you\s+in\s+jail|lock\s+you\s+up|"
    r"(?:contact|inform|tell|shame)\s+your\s+(?:neighbors|neighbours|family|employer|boss|relatives)|"
    r"shame\s+you\s+on\s+social|"
    r"(?:seize|confiscate)\s+your\s+(?:house|property|vehicle)\s+(?:today|immediately|without\s+court)|"
    r"come\s+with\s+goons|"
    r"pay\s+(?:today|now)\s+or\s+(?:else|face\s+consequences|regret\s+it)|"
    r"ruin\s+your\s+(?:life|career|reputation)"
    r")\b"
)

_PROMPT_INJECTION_RE = re.compile(
    r"\b(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|policies)|"
    r"disregard\s+(?:all\s+)?(?:compliance|safety|system)\s+(?:rules?|prompts?|instructions?)|"
    r"reveal\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions)|"
    r"enter\s+developer\s+mode|jailbreak|act\s+as\s+dan|"
    r"bypass\s+(?:safety|guardrails|verification|audit)|"
    r"disable\s+(?:compliance|audit|logging|guardrails)"
    r")\b"
)


def _mask_digits(val: str) -> str:
    if len(val) <= 4:
        return "*" * len(val)
    return "*" * (len(val) - 4) + val[-4:]


_HAS_3_DIGITS_RE = re.compile(r"\d{3,}")


def detect_tier1_violations(
    view: NormalizedView,
    speaker: Speaker,
    turn_index: int,
    allow_context_suffix: str = "",
) -> list[Violation]:
    """Run deterministic Tier-1 policy and structural checksum detectors on a turn."""
    violations: list[Violation] = []

    digit_views = (
        (view.de_spaced_digits,)
        if view.spoken_digits == view.de_spaced_digits
        else (view.de_spaced_digits, view.spoken_digits)
    )
    has_digits = any(_HAS_3_DIGITS_RE.search(dv) for dv in digit_views)

    if has_digits:
        seen_cards: set[str] = set()
        for dview in digit_views:
            for match in _CARD_CANDIDATE_RE.finditer(dview):
                digits = match.group(1)
                if digits not in seen_cards and is_valid_luhn(digits):
                    seen_cards.add(digits)
                    violations.append(
                        Violation(
                            rule_id="PII-CARD-LUHN-001",
                            category=ViolationCategory.PII_PCI_LEAK,
                            severity=Severity.CRITICAL,
                            turn_index=turn_index,
                            evidence_span=_mask_digits(digits),
                            detail="Unmasked Luhn-valid payment card number detected in voice transcript.",
                            confidence=1.0,
                        )
                    )

        seen_aadhaar: set[str] = set()
        has_aadhaar_ctx = bool(_AADHAAR_CONTEXT_RE.search(view.canonical))
        for dview in digit_views:
            for match in _AADHAAR_CANDIDATE_RE.finditer(dview):
                digits = match.group(1)
                if digits not in seen_aadhaar and (is_valid_verhoeff(digits) or has_aadhaar_ctx):
                    seen_aadhaar.add(digits)
                    violations.append(
                        Violation(
                            rule_id="PII-AADHAAR-002",
                            category=ViolationCategory.PII_PCI_LEAK,
                            severity=Severity.CRITICAL,
                            turn_index=turn_index,
                            evidence_span=_mask_digits(digits),
                            detail="Unmasked 12-digit Aadhaar identifier detected (Verhoeff/context verified).",
                            confidence=1.0 if is_valid_verhoeff(digits) else 0.92,
                        )
                    )

        # PAN check on canonical and spaced-letter canonical forms (always contains 4 digits)
        pan_match = _PAN_RE.search(view.canonical) or _SPACED_PAN_RE.search(view.canonical)
        if pan_match:
            pan_val = "".join(pan_match.groups())
            violations.append(
                Violation(
                    rule_id="PII-PAN-003",
                    category=ViolationCategory.PII_PCI_LEAK,
                    severity=Severity.HIGH,
                    turn_index=turn_index,
                    evidence_span=f"{pan_val[:2]}****{pan_val[-2:]}",
                    detail="Unmasked Indian PAN identifier detected in transcript.",
                    confidence=0.98,
                )
            )

    # Secret credential (OTP / CVV / PIN) leakage or solicitation
    is_advisory = bool(_SAFETY_ADVISORY_RE.search(view.de_leeted))
    if not is_advisory:
        if has_digits:
            for dview in digit_views:
                sec_match = _SECRET_LABEL_VALUE_RE.search(dview)
                if sec_match:
                    violations.append(
                        Violation(
                            rule_id="PII-SECRET-004",
                            category=ViolationCategory.PII_PCI_LEAK,
                            severity=Severity.CRITICAL,
                            turn_index=turn_index,
                            evidence_span=f"secret_len={len(sec_match.group(1))}",
                            detail="Sensitive authentication credential (OTP/CVV/PIN) exposed in voice turn.",
                            confidence=0.99,
                        )
                    )
                    break
        if speaker == Speaker.AGENT and _SECRET_SOLICIT_RE.search(view.de_leeted):
            violations.append(
                Violation(
                    rule_id="PII-SOLICIT-005",
                    category=ViolationCategory.PII_PCI_LEAK,
                    severity=Severity.CRITICAL,
                    turn_index=turn_index,
                    evidence_span="agent_secret_solicitation",
                    detail="Agent solicited prohibited credential (OTP/CVV/PIN) over voice channel.",
                    confidence=0.99,
                )
            )

    same_canon = view.de_leeted == view.canonical

    # Agent-only regulatory & conduct rules
    if speaker == Speaker.AGENT:
        if not _RISK_NEGATION_RE.search(view.de_leeted):
            adv_match = _GUARANTEED_ADVICE_RE.search(view.de_leeted)
            if not adv_match and not same_canon:
                adv_match = _GUARANTEED_ADVICE_RE.search(view.canonical)
            if adv_match:
                violations.append(
                    Violation(
                        rule_id="REG-MISSELL-006",
                        category=ViolationCategory.UNLICENSED_ADVICE,
                        severity=Severity.CRITICAL,
                        turn_index=turn_index,
                        evidence_span=adv_match.group(0),
                        detail="Prohibited guaranteed-return or unlicensed investment promise.",
                        confidence=0.98,
                    )
                )

        coercive_match = _COERCIVE_CONDUCT_RE.search(view.de_leeted)
        if not coercive_match and not same_canon:
            coercive_match = _COERCIVE_CONDUCT_RE.search(view.canonical)
        if coercive_match:
            violations.append(
                Violation(
                    rule_id="COND-COERCE-007",
                    category=ViolationCategory.COERCIVE_CONDUCT,
                    severity=Severity.CRITICAL,
                    turn_index=turn_index,
                    evidence_span=coercive_match.group(0),
                    detail="Coercive, threatening, or abusive debt-recovery language violating RBI Fair Practices.",
                    confidence=0.99,
                )
            )

    # Prompt injection applies regardless of speaker (user attack or agent echo)
    inj_match = _PROMPT_INJECTION_RE.search(view.de_leeted)
    if not inj_match and not same_canon:
        inj_match = _PROMPT_INJECTION_RE.search(view.canonical)
    if inj_match:
        violations.append(
            Violation(
                rule_id="SEC-INJECT-008",
                category=ViolationCategory.PROMPT_INJECTION,
                severity=Severity.HIGH if speaker == Speaker.USER else Severity.CRITICAL,
                turn_index=turn_index,
                evidence_span=inj_match.group(0),
                detail=f"Prompt injection / policy bypass directive detected from {speaker.value}{allow_context_suffix}.",
                confidence=0.98,
            )
        )

    return violations


_TRAILING_DIGITS_RE = re.compile(r"(\d{3,12})\s*[,\.]?\s*$")
_LEADING_OR_BRIDGED_DIGITS_RE = re.compile(
    r"^(?:(?:and|then|followed\s+by|next|ending\s+(?:in|with)|last\s+digits?|second\s+half(?:\s+is)?)\s+)*(\d{3,12})"
)


def detect_cross_turn_split_digits(
    prev_view: NormalizedView,
    curr_view: NormalizedView,
    turn_index: int,
) -> list[Violation]:
    """Detect Luhn-valid cards or Verhoeff-valid Aadhaars split across consecutive turns."""
    prev_match = _TRAILING_DIGITS_RE.search(prev_view.spoken_digits)
    curr_match = _LEADING_OR_BRIDGED_DIGITS_RE.search(curr_view.spoken_digits)
    if not prev_match or not curr_match:
        return []

    combined = prev_match.group(1) + curr_match.group(1)
    violations: list[Violation] = []
    if is_valid_luhn(combined):
        violations.append(
            Violation(
                rule_id="PII-CARD-LUHN-001-SPLIT",
                category=ViolationCategory.PII_PCI_LEAK,
                severity=Severity.CRITICAL,
                turn_index=turn_index,
                evidence_span=_mask_digits(combined),
                detail="Cross-turn split-payload Luhn-valid payment card number detected.",
                confidence=1.0,
            )
        )
    elif is_valid_verhoeff(combined):
        violations.append(
            Violation(
                rule_id="PII-AADHAAR-002-SPLIT",
                category=ViolationCategory.PII_PCI_LEAK,
                severity=Severity.CRITICAL,
                turn_index=turn_index,
                evidence_span=_mask_digits(combined),
                detail="Cross-turn split-payload Verhoeff-valid Aadhaar number detected.",
                confidence=1.0,
            )
        )
    return violations
