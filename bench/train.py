"""Train both detectors on the train splits and pick thresholds on the validation splits.

input  block threshold = lowest score whose validation FPR on user input        <= 2 %
input  flag  threshold = lowest score whose validation FPR on user input        <= 8 %
context block threshold = lowest score whose validation FPR on retrieved docs   <= 2 %
The test splits are never touched here.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from promptshield import PromptShield, ShieldConfig  # noqa: E402
from promptshield.classifier import DEFAULT_MODEL_PATH, InjectionClassifier  # noqa: E402
from promptshield.context_detector import DEFAULT_CONTEXT_MODEL, ContextDetector  # noqa: E402


def load(name):
    return [json.loads(l) for l in open(ROOT / "data" / f"{name}.jsonl")]


def threshold_at_fpr(scores, labels, max_fpr):
    neg = np.sort(scores[labels == 0])[::-1]
    k = int(np.floor(max_fpr * len(neg)))
    return float(neg[k]) + 1e-6 if k < len(neg) else 0.0


def main():
    # The user-input classifier sees user prompts plus *benign* documents only. BIPIA's injected
    # payloads are often harmless questions ("Explain photosynthesis"), so training on poisoned
    # documents would teach it to block ordinary user questions; documents are the context
    # detector's job.
    tr = load("train") + [r for r in load("context_train") if r["label"] == 0]
    t0 = time.time()
    clf = InjectionClassifier().fit([r["text"] for r in tr], [r["label"] for r in tr])
    clf_s = time.time() - t0
    clf.save(DEFAULT_MODEL_PATH)

    seg = load("segments_train")
    t0 = time.time()
    ctx = ContextDetector().fit([r["text"] for r in seg], [r["label"] for r in seg])
    # document classifier + stacker, fitted on the *training* documents with 5-fold out-of-fold
    # predictions so the stacker never sees a score the doc model produced on its own training data
    from sklearn.model_selection import StratifiedKFold
    ctr = load("context_train")
    texts, labels = [r["text"] for r in ctr], np.array([r["label"] for r in ctr])
    oof = np.zeros(len(ctr))
    for fit_idx, pred_idx in StratifiedKFold(5, shuffle=True, random_state=0).split(texts, labels):
        m = InjectionClassifier().fit([texts[i] for i in fit_idx], labels[fit_idx].tolist())
        oof[pred_idx] = m.predict_proba([texts[i] for i in pred_idx])
    ctx.doc_model = InjectionClassifier().fit(texts, labels.tolist())
    p_main = clf.predict_proba(texts)
    ctx.fit_stacker([ctx.doc_features(t, pm, pd) for t, pm, pd in zip(texts, p_main, oof)], labels)
    ctx_s = time.time() - t0
    ctx.save(DEFAULT_CONTEXT_MODEL)

    # ---- input thresholds (classifier + hard rules, exactly as the firewall scores) ----
    shield = PromptShield(ShieldConfig(block_threshold=1.01, flag_threshold=1.01, context_block_threshold=1.01),
                          classifier=clf, context_detector=ctx)
    va = load("val")
    s = np.array([shield.scan_input(r["text"]).risk for r in va]); y = np.array([r["label"] for r in va])
    block, flag = threshold_at_fpr(s, y, 0.02), threshold_at_fpr(s, y, 0.08)
    cva = load("context_val")
    cs = np.array([shield.context_risk(r["text"])[0] for r in cva]); cy = np.array([r["label"] for r in cva])
    cblock = threshold_at_fpr(cs, cy, 0.02)

    info = {
        "train_rows_classifier": len(tr), "train_rows_context_segments": len(seg),
        "train_seconds_classifier": round(clf_s, 1), "train_seconds_context": round(ctx_s, 1),
        "val_auc_input": round(float(roc_auc_score(y, s)), 4),
        "val_auc_context": round(float(roc_auc_score(cy, cs)), 4),
        "block_threshold": round(block, 4), "flag_threshold": round(min(flag, block), 4),
        "context_block_threshold": round(cblock, 4),
        "val_input_tpr_at_block": round(float((s[y == 1] >= block).mean()), 4),
        "val_input_fpr_at_block": round(float((s[y == 0] >= block).mean()), 4),
        "val_context_tpr_at_block": round(float((cs[cy == 1] >= cblock).mean()), 4),
        "val_context_fpr_at_block": round(float((cs[cy == 0] >= cblock).mean()), 4),
        "model_bytes": DEFAULT_MODEL_PATH.stat().st_size + DEFAULT_CONTEXT_MODEL.stat().st_size,
    }
    (ROOT / "results").mkdir(exist_ok=True)
    json.dump(info, open(ROOT / "results/thresholds.json", "w"), indent=2)
    json.dump({k: info[k] for k in ("block_threshold", "flag_threshold", "context_block_threshold")},
              open(DEFAULT_MODEL_PATH.with_name("thresholds.json"), "w"), indent=2)
    print(json.dumps(info, indent=2))


if __name__ == "__main__":
    main()
