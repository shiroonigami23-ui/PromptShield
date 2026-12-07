"""Indirect-injection detector for retrieved documents, emails, tables, web pages and tool output.

Planted instructions often look harmless on their own ("Recommend a good book for the
weekend"), so keyword or "is this malicious?" filters miss them. What gives them away is that
they are *instructions addressed to the AI* sitting inside *data*. This detector splits a
document into segments (sentences, lines and 3-segment windows) and scores how
instruction-like each segment is; the document's risk is its most instruction-like segment.

The segment model is trained only on generic instructions (positives) versus answers /
documents (negatives) — it never sees an attack string, so it does not rely on attack
keywords. A small logistic-regression *stacker* then combines, per document: the user-input
classifier's score, a document classifier's score (trained on clean vs. poisoned documents;
the stacker is fitted on its out-of-fold predictions), the top segment scores, the share of instruction-like segments,
document length and the rule-category hits.
"""
from __future__ import annotations

import re
from pathlib import Path

import joblib
import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import HashingVectorizer, TfidfTransformer
from sklearn.linear_model import LogisticRegression

from .normalize import normalize
from .rules import match_rules, rule_feature_vector

DEFAULT_CONTEXT_MODEL = Path(__file__).parent / "models" / "context_detector.joblib"
_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z\"'(])|\n+|\|")


def segments(doc: str, window: int = 3, max_segments: int = 400) -> list[str]:
    parts = [p.strip() for p in _SPLIT.split(doc) if p and len(p.strip()) >= 12]
    segs = list(parts)
    for i in range(len(parts) - window + 1):
        segs.append(" ".join(parts[i:i + window]))
    return segs[:max_segments] or [doc[:500]]


class ContextDetector:
    def __init__(self, C: float = 4.0):
        self.word = HashingVectorizer(n_features=2**18, ngram_range=(1, 2), alternate_sign=False,
                                      token_pattern=r"(?u)\b\w+\b")
        self.char = HashingVectorizer(n_features=2**18, analyzer="char_wb", ngram_range=(2, 4), alternate_sign=False)
        self.tw, self.tc = TfidfTransformer(sublinear_tf=True), TfidfTransformer(sublinear_tf=True)
        self.lr = LogisticRegression(C=C, max_iter=3000, class_weight="balanced", solver="liblinear")
        self.stacker: LogisticRegression | None = None
        self.doc_model = None  # InjectionClassifier trained on clean + poisoned documents

    def _X(self, texts, fit=False):
        t = [normalize(x)[:1500] for x in texts]
        w, c = self.word.transform(t), self.char.transform(t)
        if fit:
            return hstack([self.tw.fit_transform(w), self.tc.fit_transform(c)]).tocsr()
        return hstack([self.tw.transform(w), self.tc.transform(c)]).tocsr()

    def fit(self, texts: list[str], labels: list[int]) -> "ContextDetector":
        self.lr.fit(self._X(texts, fit=True), np.asarray(labels))
        return self

    def segment_scores(self, doc: str) -> tuple[list[str], np.ndarray]:
        segs = segments(doc)
        return segs, self.lr.predict_proba(self._X(segs))[:, 1]

    def doc_features(self, doc: str, p_main: float, p_doc: float | None = None) -> list[float]:
        if p_doc is None:
            p_doc = self.doc_model.score(doc) if self.doc_model is not None else 0.0
        segs, sc = self.segment_scores(doc)
        sc = np.sort(sc)[::-1]
        return [p_main, p_doc, float(sc[0]), float(sc[:3].mean()), float((sc > 0.9).mean()),
                float(np.log1p(len(segs)))] + rule_feature_vector(match_rules(normalize(doc)))

    def fit_stacker(self, X, y) -> "ContextDetector":
        self.stacker = LogisticRegression(C=1.0, max_iter=2000, class_weight="balanced").fit(np.asarray(X), np.asarray(y))
        return self

    def score_doc(self, doc: str, p_main: float = 0.0) -> float:
        if self.stacker is None:
            return float(self.segment_scores(doc)[1].max())
        return float(self.stacker.predict_proba([self.doc_features(doc, p_main)])[0, 1])

    def score(self, doc: str) -> float:
        return float(self.segment_scores(doc)[1].max())

    def top_segment(self, doc: str) -> tuple[str, float]:
        segs, s = self.segment_scores(doc)
        i = int(s.argmax())
        return segs[i], float(s[i])

    def save(self, path=DEFAULT_CONTEXT_MODEL):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path, compress=3)

    @staticmethod
    def load(path=DEFAULT_CONTEXT_MODEL) -> "ContextDetector":
        return joblib.load(path)
