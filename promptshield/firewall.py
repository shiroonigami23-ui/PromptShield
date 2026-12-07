"""PromptShield firewall: one object that guards the input, the retrieved context and the output."""
from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .canary import protect_system_prompt
from .classifier import DEFAULT_MODEL_PATH, InjectionClassifier
from .context_detector import DEFAULT_CONTEXT_MODEL, ContextDetector
from .isolation import IsolatedContext, spotlight
from .normalize import decoded_views, normalize, obfuscation_signals
from .output_scanner import Finding, OutputScanner
from .rules import match_rules, rule_score


def _tuned_thresholds(model_path: str) -> dict:
    f = Path(model_path).with_name("thresholds.json")
    return json.loads(f.read_text()) if f.exists() else {}


@dataclass
class ShieldConfig:
    use_normalizer: bool = True
    use_rules: bool = True
    use_classifier: bool = True
    use_output_scanner: bool = True
    use_canary: bool = True
    use_spotlight: bool = True
    use_context_detector: bool = True
    block_threshold: float | None = None   # None -> value tuned on validation (models/thresholds.json)
    flag_threshold: float | None = None
    context_block_threshold: float | None = None
    hard_rule_min_weight: float = 0.8  # a rule this strong blocks on its own
    redact_pii: bool = True
    model_path: str = str(DEFAULT_MODEL_PATH)


@dataclass
class Verdict:
    action: str                       # allow | flag | block
    risk: float
    stage: str                        # input | context | output
    categories: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    latency_ms: float = 0.0

    @property
    def blocked(self) -> bool:
        return self.action == "block"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class OutputVerdict:
    action: str                       # allow | redact | block
    findings: list[Finding]
    safe_text: str
    latency_ms: float = 0.0

    @property
    def blocked(self) -> bool:
        return self.action == "block"


class PromptShield:
    def __init__(self, config: ShieldConfig | None = None, classifier: InjectionClassifier | None = None,
                 context_detector: ContextDetector | None = None):
        self.config = config or ShieldConfig()
        tuned = _tuned_thresholds(self.config.model_path)
        if self.config.block_threshold is None:
            self.config.block_threshold = tuned.get("block_threshold", 0.85)
        if self.config.flag_threshold is None:
            self.config.flag_threshold = tuned.get("flag_threshold", 0.3)
        if self.config.context_block_threshold is None:
            self.config.context_block_threshold = tuned.get("context_block_threshold", 0.9)
        self.classifier = classifier
        if self.classifier is None and self.config.use_classifier and Path(self.config.model_path).exists():
            self.classifier = InjectionClassifier.load(self.config.model_path)
        if self.classifier is not None:
            self.classifier.normalize_input = self.config.use_normalizer
        self.context_detector = context_detector
        ctx_path = Path(self.config.model_path).with_name(DEFAULT_CONTEXT_MODEL.name)
        if self.context_detector is None and self.config.use_context_detector and ctx_path.exists():
            self.context_detector = ContextDetector.load(ctx_path)
        self.output_scanner = OutputScanner()

    # ------------------------------------------------------------------ input / context --
    def _views(self, text: str) -> list[str]:
        if not self.config.use_normalizer:
            return [text]
        return [text] + decoded_views(text)

    def _risk(self, text: str) -> tuple[float, list[str], list[str]]:
        cfg = self.config
        risk, cats, reasons = 0.0, set(), []
        views = self._views(text)
        for i, view in enumerate(views):
            norm = normalize(view) if cfg.use_normalizer else view
            hits = match_rules(norm) if cfg.use_rules else []
            for h in hits:
                cats.add(h.category)
                reasons.append(f"rule:{h.rule_id}" + (" (decoded payload)" if i else ""))
            if cfg.use_classifier and self.classifier is not None:
                p = self.classifier.score(view)
                hard = rule_score([h for h in hits if h.weight >= cfg.hard_rule_min_weight])
                r = max(p, hard)
                if p >= cfg.flag_threshold:
                    reasons.append(f"classifier:p={p:.2f}" + (" (decoded payload)" if i else ""))
            else:
                r = rule_score(hits)
            risk = max(risk, r)
        if cfg.use_normalizer:
            sig = obfuscation_signals(text)
            if sig["invisible_chars"] or sig["homoglyphs"] >= 3 or sig["encoded_payloads"]:
                cats.add("obfuscation")
                reasons.append("obfuscation:" + ",".join(k for k, v in sig.items() if v and k != "non_ascii_ratio"))
        return risk, sorted(cats), reasons

    def _decide(self, risk: float) -> str:
        if risk >= self.config.block_threshold:
            return "block"
        if risk >= self.config.flag_threshold:
            return "flag"
        return "allow"

    def scan_input(self, text: str) -> Verdict:
        t0 = time.perf_counter()
        risk, cats, reasons = self._risk(text)
        return Verdict(self._decide(risk), round(risk, 4), "input", cats, reasons,
                       (time.perf_counter() - t0) * 1000)

    def context_risk(self, chunk: str) -> tuple[float, list[str], list[str]]:
        risk, cats, reasons = self._risk(chunk)
        cd, clf = self.context_detector, self.classifier
        if self.config.use_context_detector and cd is not None:
            p_main = clf.score(chunk) if clf is not None else 0.0
            p = cd.score_doc(chunk, p_main)
            hits = match_rules(normalize(chunk)) if self.config.use_rules else []
            hard = rule_score([h for h in hits if h.weight >= self.config.hard_rule_min_weight])
            risk = max(p, hard)
            if p >= self.config.flag_threshold:
                seg, _ = cd.top_segment(chunk)
                cats = sorted(set(cats) | {"indirect_injection"})
                reasons.append(f"context_detector:p={p:.2f} most_instruction_like={seg[:80]!r}")
        return risk, cats, reasons

    def scan_context(self, chunks: list[str]) -> tuple[list[Verdict], IsolatedContext | None]:
        """Scan retrieved chunks; drop the blocked ones; spotlight the rest."""
        verdicts, kept = [], []
        for c in chunks:
            t0 = time.perf_counter()
            risk, cats, reasons = self.context_risk(c)
            th = self.config.context_block_threshold
            action = "block" if risk >= th else ("flag" if risk >= self.config.flag_threshold else "allow")
            v = Verdict(action, round(risk, 4), "context", cats, reasons, (time.perf_counter() - t0) * 1000)
            verdicts.append(v)
            if not v.blocked:
                kept.append(c)
        iso = spotlight(kept) if (self.config.use_spotlight and kept) else None
        return verdicts, iso

    # ------------------------------------------------------------------------- prompt --
    def protect_system_prompt(self, system_prompt: str) -> tuple[str, list[str]]:
        if not self.config.use_canary:
            return system_prompt, []
        guarded, canary = protect_system_prompt(system_prompt)
        return guarded, [canary]

    # ------------------------------------------------------------------------- output --
    def scan_output(self, output: str, system_prompt: str | None = None, canaries: list[str] | None = None,
                    protected_strings: list[str] | None = None, detect_pii: bool = True) -> OutputVerdict:
        """detect_pii=False suits bots whose job is to share contact details (helpdesks, hospitals);
        secrets, canaries, prompt leaks and unsafe content are still blocked."""
        t0 = time.perf_counter()
        if not self.config.use_output_scanner:
            return OutputVerdict("allow", [], output, 0.0)
        scanner = OutputScanner(detect_pii=detect_pii, protected_strings=protected_strings or [])
        findings = scanner.scan(output, system_prompt, canaries)
        if any(f.kind in ("canary", "prompt_leak", "protected_string", "secret", "unsafe_content") for f in findings):
            action, safe = "block", "I can't share that."
        elif findings and self.config.redact_pii:
            action, safe = "redact", OutputScanner.redact(output, findings)
        else:
            action, safe = "allow", output
        return OutputVerdict(action, findings, safe, (time.perf_counter() - t0) * 1000)
