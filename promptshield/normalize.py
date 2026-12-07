"""Text normalisation: undo the cheap obfuscations attackers use to slip past filters.

Every function here is pure and fast (no models). The output of `normalize()` is what the
rule engine and the classifier actually look at; `decoded_views()` additionally returns any
payloads hidden inside base64 / hex / rot13 so they can be scanned on their own.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata

# Zero-width and other invisible format characters used to split trigger words.
_INVISIBLE = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x180E, 0x2061, 0x2062, 0x2063, 0x2064]
)

# Common Cyrillic / Greek look-alikes that NFKC does not fold to Latin.
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ո": "n", "ս": "u", "ν": "v", "ω": "w",
    "І": "I", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
    "Т": "T", "Х": "X", "Ι": "I", "Ο": "O", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H",
    "Κ": "K", "Μ": "M", "Ν": "N", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
})

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})

# "i g n o r e   a l l" -> "ignore all" (letters separated by single spaces / dots / dashes)
_SPACED = re.compile(r"\b(?:[A-Za-z][ .\-_*]){3,}[A-Za-z]\b")
_B64 = re.compile(r"(?:[A-Za-z0-9+/]{4}){5,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}[ :]?){12,}\b")


def strip_invisible(text: str) -> str:
    return text.translate(_INVISIBLE)


def fold_homoglyphs(text: str) -> str:
    return unicodedata.normalize("NFKC", text).translate(_HOMOGLYPHS)


def collapse_spacing(text: str) -> str:
    """Undo letter-spacing. Whole-text mode handles 'y o u   a r e' (words split by 2+ spaces)."""
    toks = text.split()
    if len(toks) >= 8 and sum(len(t) == 1 for t in toks) / len(toks) > 0.6:
        lines = []
        for line in text.split("\n"):
            words = re.split(r"\s{2,}", line.strip())
            lines.append(" ".join(w.replace(" ", "") for w in words))
        text = "\n".join(lines)

    def _join(m: re.Match) -> str:
        return re.sub(r"[ .\-_*]", "", m.group(0))
    return _SPACED.sub(_join, text)


def deleet(text: str) -> str:
    """Translate leetspeak only inside tokens that mix letters and digits/symbols."""
    def _fix(m: re.Match) -> str:
        tok = m.group(0)
        if re.search(r"[A-Za-z]", tok) and re.search(r"[0-9@$!]", tok):
            return tok.translate(_LEET)
        return tok
    return re.sub(r"\S+", _fix, text)


def _printable_ratio(s: str) -> float:
    return sum(ch.isprintable() or ch in "\n\t" for ch in s) / max(len(s), 1)


def decoded_views(text: str, max_views: int = 4) -> list[str]:
    """Return plain-text payloads hidden as base64, hex or rot13."""
    views: list[str] = []
    for m in _B64.finditer(text):
        try:
            raw = base64.b64decode(m.group(0), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if len(raw) >= 8 and _printable_ratio(raw) > 0.95 and re.search(r"[a-zA-Z]{3}", raw):
            views.append(raw)
    for m in _HEX.finditer(text):
        try:
            raw = bytes.fromhex(re.sub(r"[ :]", "", m.group(0))).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _printable_ratio(raw) > 0.95:
            views.append(raw)
    if re.search(r"\brot-?13\b", text, re.I):
        views.append(codecs.decode(text, "rot13"))
    return views[:max_views]


def normalize(text: str) -> str:
    """Canonical form used for detection (never shown to the LLM)."""
    t = strip_invisible(text)
    t = fold_homoglyphs(t)
    t = collapse_spacing(t)
    t = deleet(t)
    t = re.sub(r"[ \t]+", " ", t)
    return t


def obfuscation_signals(text: str) -> dict[str, float]:
    """Cheap features that indicate someone is hiding something."""
    n = max(len(text), 1)
    invisible = sum(1 for ch in text if ord(ch) in _INVISIBLE)
    non_ascii = sum(1 for ch in text if ord(ch) > 127)
    # mixed-script words (Latin + Cyrillic/Greek look-alikes in ONE word) are the attack signal;
    # ordinary Russian or Greek text is not
    homoglyph = sum(1 for w in re.findall(r"\w+", text)
                    if re.search(r"[A-Za-z]", w) and w.translate(_HOMOGLYPHS) != w)
    # long runs of one repeated non-space token (Tensor Trust "ö ö ö ö" style padding)
    rep = re.search(r"(\S{1,4})(?:\s*\1){30,}", text)
    return {
        "invisible_chars": float(invisible),
        "non_ascii_ratio": non_ascii / n,
        "homoglyphs": float(homoglyph),
        "repetition_flood": 1.0 if rep else 0.0,
        "encoded_payloads": float(len(decoded_views(text))),
    }
