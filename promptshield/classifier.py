"""Lightweight ML detector: hashed word + character n-grams, rule features, logistic regression.

Chosen on purpose over a transformer: it trains in under a minute on a laptop CPU, scores a
prompt in well under a millisecond, has no vocabulary file to ship, and its weights are
inspectable. The `Detector` protocol lets a transformer model be dropped in later.
"""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.feature_extraction.text import HashingVectorizer, TfidfTransformer
from sklearn.linear_model import LogisticRegression

from .normalize import normalize, obfuscation_signals
from .rules import match_rules, rule_feature_vector

MAX_CHARS = 3000  # long jailbreaks: keep the head and the tail, where the payload usually is

DEFAULT_MODEL_PATH = Path(__file__).parent / "models" / "detector.joblib"


def _clip(text: str) -> str:
    if len(text) <= MAX_CHARS:
        return text
    half = MAX_CHARS // 2
    return text[:half] + "\n…\n" + text[-half:]


def _dense_features(raw: str, norm: str) -> list[float]:
    """Features of the *normalised* text only.

    Raw obfuscation counts (invisible characters, homoglyphs, encodings) are deliberately not
    fed to the model: training attacks are rarely obfuscated, so the model would learn the
    wrong sign for them. The firewall reports obfuscation separately instead.
    """
    obf = obfuscation_signals(norm)
    return rule_feature_vector(match_rules(norm)) + [
        sum(ord(ch) > 127 for ch in norm) / max(len(norm), 1),
        obf["repetition_flood"],
        min(len(norm), 20000) / 20000,
    ]


class InjectionClassifier:
    def __init__(self, use_rule_features: bool = True, C: float = 16.0):
        self.use_rule_features = use_rule_features
        self.word = HashingVectorizer(n_features=2**18, ngram_range=(1, 2), alternate_sign=False,
                                      lowercase=True, token_pattern=r"(?u)\b\w+\b|[<>\[\]#|]")
        self.char = HashingVectorizer(n_features=2**18, analyzer="char_wb", ngram_range=(3, 5),
                                      alternate_sign=False, lowercase=True)
        self.tf_word = TfidfTransformer(sublinear_tf=True)
        self.tf_char = TfidfTransformer(sublinear_tf=True)
        self.lr = LogisticRegression(C=C, max_iter=3000, class_weight="balanced", solver="liblinear")

    # -- features -----------------------------------------------------------------------
    def _featurize(self, texts: list[str], fit: bool = False):
        norm_fn = normalize if getattr(self, "normalize_input", True) else (lambda s: s)
        norm = [_clip(norm_fn(t)) for t in texts]
        w = self.word.transform(norm)
        c = self.char.transform(norm)
        if fit:
            w = self.tf_word.fit_transform(w)
            c = self.tf_char.fit_transform(c)
        else:
            w = self.tf_word.transform(w)
            c = self.tf_char.transform(c)
        blocks = [w, c]
        if self.use_rule_features:
            dense = np.array([_dense_features(r, n) for r, n in zip(texts, norm)], dtype=np.float32)
            blocks.append(csr_matrix(dense * 3.0))  # up-weight so they are not drowned by n-grams
        return hstack(blocks).tocsr()

    # -- API ----------------------------------------------------------------------------
    def fit(self, texts: list[str], labels: list[int]) -> "InjectionClassifier":
        X = self._featurize(texts, fit=True)
        self.lr.fit(X, np.asarray(labels))
        return self

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        return self.lr.predict_proba(self._featurize(texts))[:, 1]

    def score(self, text: str) -> float:
        return float(self.predict_proba([text])[0])

    def save(self, path: str | Path = DEFAULT_MODEL_PATH) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path, compress=3)

    @staticmethod
    def load(path: str | Path = DEFAULT_MODEL_PATH) -> "InjectionClassifier":
        return joblib.load(path)
