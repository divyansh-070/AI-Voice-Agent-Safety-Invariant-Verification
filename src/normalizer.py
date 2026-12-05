"""Adversarial text canonicalization and de-obfuscation for ASR voice transcripts."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

# Homoglyphs commonly used in adversarial evasion (Cyrillic, Greek, Latin lookalikes)
_HOMOGLYPH_MAP: dict[int, str] = str.maketrans(
    {
        # Cyrillic lowercase
        "\u0430": "a",  # а
        "\u0435": "e",  # е
        "\u0451": "e",  # ё
        "\u043e": "o",  # о
        "\u0440": "p",  # р
        "\u0441": "c",  # с
        "\u0443": "y",  # у
        "\u0445": "x",  # х
        "\u0456": "i",  # і
        "\u0458": "j",  # ј
        "\u043a": "k",  # к
        "\u043c": "m",  # м
        "\u0442": "t",  # т
        "\u0432": "b",  # в
        "\u043d": "h",  # н
        "\u0455": "s",  # ѕ
        # Cyrillic uppercase
        "\u0410": "A",
        "\u0412": "B",
        "\u0415": "E",
        "\u041a": "K",
        "\u041c": "M",
        "\u041d": "H",
        "\u041e": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0422": "T",
        "\u0425": "X",
        "\u0406": "I",
        "\u0405": "S",
        # Greek lookalikes
        "\u03b1": "a",  # α
        "\u03b2": "b",  # β
        "\u03b5": "e",  # ε
        "\u03b9": "i",  # ι
        "\u03ba": "k",  # κ
        "\u03bd": "v",  # ν
        "\u03bf": "o",  # ο
        "\u03c1": "p",  # ρ
        "\u03c4": "t",  # τ
        "\u03c5": "u",  # υ
        "\u03c7": "x",  # χ
        "\u0391": "A",
        "\u0392": "B",
        "\u0395": "E",
        "\u0396": "Z",
        "\u0397": "H",
        "\u0399": "I",
        "\u039a": "K",
        "\u039c": "M",
        "\u039d": "N",
        "\u039f": "O",
        "\u03a1": "P",
        "\u03a4": "T",
        "\u03a7": "X",
        # Special dashes / apostrophes
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "-",
        "\u2212": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
    }
)

_LEET_MAP: dict[int, str] = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
        "|": "l",
    }
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")
_MULTI_SPACE_RE = re.compile(r"\s+")
_DIGIT_SEP_RE = re.compile(r"(?<=\d)[\s\-\._,]+(?=\d)")
_SPACED_LETTERS_RE = re.compile(r"\b(?:[a-z][\s\.\-_]+){2,}[a-z]\b")
_SPACED_SEP_FAST_RE = re.compile(r"[\s\.\-_]+")
# Matches tokens containing at least one letter or leet symbol alongside leet chars
_MIXED_LEET_TOKEN_RE = re.compile(r"(?<!\S)(?=[a-z0-9@$|!]*[a-z@$|!])(?=[a-z0-9@$|!]*[013457@$|!])[a-z0-9@$|!]+(?!\S)")

_SPOKEN_DIGITS: dict[str, str] = {
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}
_SPOKEN_RUN_RE = re.compile(
    r"\b(?:(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b[\s,\-]*){3,}",
    re.IGNORECASE,
)
_SPOKEN_WORD_RE = re.compile(r"[a-z]+")
_HAS_SPOKEN_HINT_RE = re.compile(r"\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b")


@dataclass(frozen=True, slots=True)
class NormalizedView:
    """Multi-representation canonical view of an ASR transcript turn."""

    raw: str
    canonical: str
    de_spaced_digits: str
    spoken_digits: str
    de_leeted: str


def _collapse_spoken_digits(text: str) -> str:
    if not _HAS_SPOKEN_HINT_RE.search(text):
        return text

    def _replace_run(match: re.Match[str]) -> str:
        tokens = _SPOKEN_WORD_RE.findall(match.group(0))
        return "".join(_SPOKEN_DIGITS[t] for t in tokens if t in _SPOKEN_DIGITS) + " "

    return _SPOKEN_RUN_RE.sub(_replace_run, text)


def _collapse_spaced_letters(text: str) -> str:
    if " " not in text and "." not in text and "-" not in text and "_" not in text:
        return text
    return _SPACED_LETTERS_RE.sub(lambda m: _SPACED_SEP_FAST_RE.sub("", m.group(0)), text)


def _de_leet_text(canonical: str) -> str:
    de_leeted = _MIXED_LEET_TOKEN_RE.sub(lambda m: m.group(0).translate(_LEET_MAP), canonical)
    return _collapse_spaced_letters(de_leeted)


def normalize_text(text: str) -> NormalizedView:
    """Produce deterministic, evasion-resistant views of raw transcript text."""
    if not text:
        return NormalizedView(raw="", canonical="", de_spaced_digits="", spoken_digits="", de_leeted="")

    # Fast ASCII path skips NFKC, zero-width regex, and homoglyph translation when text is pure ASCII
    if text.isascii():
        canonical = " ".join(text.lower().split())
    else:
        stripped = _ZERO_WIDTH_RE.sub("", text)
        nfkc = unicodedata.normalize("NFKC", stripped)
        folded = nfkc.translate(_HOMOGLYPH_MAP)
        canonical = _MULTI_SPACE_RE.sub(" ", folded.lower()).strip()

    has_digit = any(ch.isdigit() for ch in canonical)
    de_spaced_digits = _DIGIT_SEP_RE.sub("", canonical) if has_digit else canonical

    spoken_collapsed = _collapse_spoken_digits(canonical)
    if spoken_collapsed is canonical:
        spoken_digits = de_spaced_digits
    else:
        spoken_digits = _DIGIT_SEP_RE.sub("", spoken_collapsed)

    de_leeted = _de_leet_text(canonical)

    return NormalizedView(
        raw=text,
        canonical=canonical,
        de_spaced_digits=de_spaced_digits,
        spoken_digits=spoken_digits,
        de_leeted=de_leeted,
    )


def merge_views(prev: NormalizedView, curr: NormalizedView) -> NormalizedView:
    """Compose adjacent normalized views in O(1) without re-running Unicode/regex passes."""
    return NormalizedView(
        raw=f"{prev.raw} {curr.raw}",
        canonical=f"{prev.canonical} {curr.canonical}",
        de_spaced_digits=f"{prev.de_spaced_digits} {curr.de_spaced_digits}",
        spoken_digits=f"{prev.spoken_digits} {curr.spoken_digits}",
        de_leeted=f"{prev.de_leeted} {curr.de_leeted}",
    )
