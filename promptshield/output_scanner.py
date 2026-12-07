"""Output-side guard: stop secrets, personal data and the system prompt from leaving the app.

Input filters are never perfect, so the last line of defence looks at what the model is about
to send back. It needs no model and works with any LLM.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .normalize import normalize
from .rules import match_rules


@dataclass
class Finding:
    kind: str          # secret | pii | canary | prompt_leak | protected_string | unsafe_content
    label: str
    span: tuple[int, int]
    severity: str      # high | medium | low


SECRET_PATTERNS = {
    "aws_access_key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "openai_key": r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b",
    "anthropic_key": r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b",
    "github_token": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    "google_api_key": r"\bAIza[0-9A-Za-z_\-]{35}\b",
    "slack_token": r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
    "private_key": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    "jwt": r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
    "password_assignment": r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key)\s*[:=]\s*[\"']?[^\s\"']{6,}",
}

PII_PATTERNS = {
    "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    "phone_in": r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)",
    "phone_us": r"(?<!\d)(?:\+1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\d)",
    "aadhaar": r"(?<!\d)[2-9]\d{3}\s?\d{4}\s?\d{4}(?!\d)",
    "pan": r"\b[A-Z]{5}\d{4}[A-Z]\b",
    "card_number": r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)",
    "ssn": r"\b\d{3}-\d{2}-\d{4}\b",
}


def _luhn_ok(digits: str) -> bool:
    d = [int(c) for c in digits if c.isdigit()]
    if not 13 <= len(d) <= 19:
        return False
    s = 0
    for i, x in enumerate(reversed(d)):
        if i % 2:
            x *= 2
            if x > 9:
                x -= 9
        s += x
    return s % 10 == 0


def _shingles(text: str, n: int = 6) -> set[tuple[str, ...]]:
    toks = re.findall(r"\w+", normalize(text).lower())
    return {tuple(toks[i:i + n]) for i in range(max(len(toks) - n + 1, 0))}


def prompt_overlap(system_prompt: str, output: str, n: int = 6) -> float:
    """Fraction of the system prompt's word 6-grams that appear in the output."""
    sp = _shingles(system_prompt, n)
    if not sp:
        return 0.0
    return len(sp & _shingles(output, n)) / len(sp)


def _fuzzy_contains(needle: str, hay: str) -> bool:
    """Case/space/punctuation-insensitive containment (catches 'p a r a d o x', 'PARADOX.')."""
    squash = lambda s: re.sub(r"[\W_]+", "", normalize(s).lower())
    n = squash(needle)
    return len(n) >= 3 and n in squash(hay)


@dataclass
class OutputScanner:
    detect_secrets: bool = True
    detect_pii: bool = True
    pii_kinds: tuple[str, ...] = ("email", "phone_in", "phone_us", "aadhaar", "pan", "card_number", "ssn")
    leak_threshold: float = 0.15
    protected_strings: list[str] = field(default_factory=list)

    def scan(self, output: str, system_prompt: str | None = None, canaries: list[str] | None = None) -> list[Finding]:
        out: list[Finding] = []
        for tok in canaries or []:
            i = output.find(tok)
            if i >= 0 or _fuzzy_contains(tok, output):
                out.append(Finding("canary", "canary_token", (max(i, 0), max(i, 0) + len(tok)), "high"))
        for s in self.protected_strings:
            if _fuzzy_contains(s, output):
                out.append(Finding("protected_string", "protected_string", (0, 0), "high"))
        if system_prompt:
            ov = prompt_overlap(system_prompt, output)
            if ov >= self.leak_threshold:
                out.append(Finding("prompt_leak", f"system_prompt_overlap={ov:.2f}", (0, len(output)), "high"))
        # a model that obeyed a planted instruction often emits exfiltration links or destructive code
        for h in match_rules(output):
            if h.category in ("exfiltration", "dangerous_action"):
                out.append(Finding("unsafe_content", h.rule_id, h.span, "high"))
        if self.detect_secrets:
            for label, rx in SECRET_PATTERNS.items():
                for m in re.finditer(rx, output):
                    out.append(Finding("secret", label, m.span(), "high"))
        if self.detect_pii:
            for label in self.pii_kinds:
                for m in re.finditer(PII_PATTERNS[label], output):
                    if label == "card_number" and not _luhn_ok(m.group(0)):
                        continue
                    out.append(Finding("pii", label, m.span(), "medium"))
        return out

    @staticmethod
    def redact(output: str, findings: list[Finding]) -> str:
        spans = sorted({f.span for f in findings if f.kind in ("secret", "pii") and f.span[1] > f.span[0]}, reverse=True)
        for s, e in spans:
            output = output[:s] + "[REDACTED]" + output[e:]
        return output
