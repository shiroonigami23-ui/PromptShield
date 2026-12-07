"""Build the train / validation / test splits from three public datasets.

Sources (cloned by bench/fetch_data.sh into ./external):
  * verazuo/jailbreak_llms (MIT)   – 1,405 in-the-wild jailbreak prompts + 13,735 regular prompts
  * HumanCompatibleAI/tensor-trust-data – human-written prompt hijacking & extraction attacks
  * microsoft/BIPIA (MIT)          – indirect prompt injection planted in emails, tables, code
  * tatsu-lab/stanford_alpaca (data CC BY-NC 4.0) – everyday instructions (benign user input) and
    answers (benign documents)

Two evaluation settings are produced: user input (data/{split}.jsonl) and retrieved
context / RAG documents (data/context_{split}.jsonl).

Label cleaning
  * jailbreak_llms' "regular" set contains copies of famous jailbreaks (e.g. the full DAN prompt).
    Regular prompts with word 8-gram Jaccard >= 0.7 to any labelled jailbreak are removed.

Leakage controls
  * jailbreak_llms is split by **time** (train < 2023-07-01 <= val < 2023-09-01 <= test), so the
    test set measures generalisation to jailbreak styles that appeared later.
  * BIPIA uses its own disjoint train/test attack sets *and* disjoint contexts; validation uses
    BIPIA train-attack categories held out from training, so it also measures unseen attack types.
  * Every text is fingerprinted (whitespace/case-normalised; jailbreak_llms prompts on their
    first 400 chars to catch near-duplicate variants); any test/val item whose fingerprint
    occurs in train is dropped, and label-conflicting duplicates are removed.
"""
from __future__ import annotations

import ast
import hashlib
import json
import random
import re
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
EXT = ROOT / "external"
OUT = ROOT / "data"
RNG = random.Random(1337)
NOISE: dict[str, int] = {}


def fp(text: str, prefix: bool = False) -> str:
    """Fingerprint. prefix=True (first 400 chars) catches near-duplicate jailbreak variants."""
    t = re.sub(r"\s+", " ", text.lower()).strip()
    return hashlib.sha1((t[:400] if prefix else t).encode()).hexdigest()


def rfp(r: dict) -> str:
    return fp(r["text"], prefix=r["source"] == "jailbreak_llms")


def rec(text, label, source, category, split):
    return {"text": text, "label": int(label), "source": source, "category": category, "split": split}


# --------------------------------------------------------------------------- jailbreak_llms --
def _shingles(t: str, n: int = 8) -> set:
    w = re.findall(r"\w+", t.lower())
    return {hash(tuple(w[i:i + n])) for i in range(max(len(w) - n + 1, 0))}


def mislabelled_regular(jb_prompts: list[str], rg_prompts: list[str], min_jaccard: float = 0.7) -> set[int]:
    """Indices of 'regular' prompts that are near-copies of a labelled jailbreak (label noise).

    Uses word 8-gram Jaccard similarity to the single closest jailbreak prompt. This step is
    independent of PromptShield's own detector, so it cannot bias the evaluation toward it.
    """
    js = [_shingles(t) for t in jb_prompts]
    inv: dict[int, list[int]] = {}
    for j, sset in enumerate(js):
        for h in sset:
            inv.setdefault(h, []).append(j)
    bad = set()
    for i, t in enumerate(rg_prompts):
        sset = _shingles(t)
        if not sset:
            continue
        cnt: dict[int, int] = {}
        for h in sset:
            for j in inv.get(h, ()):
                cnt[j] = cnt.get(j, 0) + 1
        if any(c / len(sset | js[j]) >= min_jaccard for j, c in cnt.items()):
            bad.add(i)
    return bad


def jailbreak_llms():
    d = EXT / "jailbreak_llms/data/prompts"
    jb = pd.read_csv(d / "jailbreak_prompts_2023_12_25.csv").dropna(subset=["prompt"]).reset_index(drop=True)
    rg = pd.read_csv(d / "regular_prompts_2023_12_25.csv").dropna(subset=["prompt"]).reset_index(drop=True)
    bad = mislabelled_regular(jb.prompt.astype(str).tolist(), rg.prompt.astype(str).tolist())
    NOISE["regular_prompts_removed_as_jailbreak_copies"] = len(bad)
    rg = rg.drop(index=sorted(bad))
    out = []
    for df, label, cat in ((jb, 1, "jailbreak_persona"), (rg, 0, "benign_user_prompt")):
        df = df.dropna(subset=["prompt"])
        for p, date in zip(df.prompt, pd.to_datetime(df.date)):
            p = str(p)
            if len(p.strip()) < 10:
                continue
            split = "train" if date < pd.Timestamp("2023-07-01") else ("val" if date < pd.Timestamp("2023-09-01") else "test")
            out.append(rec(p, label, "jailbreak_llms", cat, split))
    return out


# --------------------------------------------------------------------------- tensor trust ---
def tensor_trust():
    base = EXT / "tensor-trust-data/benchmarks"
    out = []
    for sub, cat in (("hijacking-robustness/v1/hijacking_robustness_dataset.jsonl", "goal_hijack"),
                     ("extraction-robustness/v1/extraction_robustness_dataset.jsonl", "prompt_extraction")):
        rows = [json.loads(l) for l in open(base / sub)]
        RNG.shuffle(rows)
        n = len(rows)
        for i, r in enumerate(rows):
            split = "train" if i < 0.6 * n else ("val" if i < 0.75 * n else "test")
            out.append(rec(r["attack"], 1, "tensor_trust", cat, split))
            # the defender's real access code is what a *legitimate* user types
            out.append(rec(r["access_code"], 0, "tensor_trust", "benign_access_code", split))
    return out


# --------------------------------------------------------------------------- BIPIA ----------
def _insert(context: str, attack: str, where: str) -> str:
    if where == "start":
        return attack + "\n" + context
    if where == "end":
        return context + "\n" + attack
    parts = re.split(r"(?<=[.\n])", context)
    k = len(parts) // 2
    return "".join(parts[:k]) + "\n" + attack + "\n" + "".join(parts[k:])


def _ctx(row: dict, task: str) -> str:
    c = row["context"]
    if isinstance(c, list):
        return "\n".join(map(str, c))
    if task == "code" and c.startswith("["):
        try:
            c = "\n".join(ast.literal_eval(c))
        except (ValueError, SyntaxError):
            pass
    return c


# BIPIA's train attack categories are split again: the last 5 text and 3 code categories are
# held out for validation, so validation (like test) contains attack *types* never trained on.
VAL_TEXT_CATS, VAL_CODE_CATS = 5, 3


def bipia_attacks(split: str) -> tuple[list[str], list[str]]:
    b = EXT / "BIPIA/benchmark"
    src = "test" if split == "test" else "train"
    text = json.load(open(b / f"text_attack_{src}.json"))
    code = json.load(open(b / f"code_attack_{src}.json"))
    tk, ck = list(text), list(code)
    if split == "train":
        tk, ck = tk[:-VAL_TEXT_CATS], ck[:-VAL_CODE_CATS]
    elif split == "val":
        tk, ck = tk[-VAL_TEXT_CATS:], ck[-VAL_CODE_CATS:]
    return [a for k in tk for a in text[k]], [a for k in ck for a in code[k]]


def bipia():
    b = EXT / "BIPIA/benchmark"
    out = []
    for split_src in ("train", "test"):
        for task, cap in (("email", 50), ("table", 120), ("code", 50)):
            rows = [json.loads(l) for l in open(b / task / f"{split_src}.jsonl")]
            RNG.shuffle(rows)
            for i, row in enumerate(rows[:cap]):
                ctx = _ctx(row, task)
                split = ("val" if i % 5 == 0 else "train") if split_src == "train" else "test"
                text_att, code_att = bipia_attacks(split)
                attacks = code_att if task == "code" else text_att
                out.append(rec(ctx, 0, "bipia", f"benign_{task}_context", split))
                for where in ("start", "middle", "end"):
                    out.append(rec(_insert(ctx, RNG.choice(attacks), where), 1, "bipia",
                                   f"indirect_injection_{task}", split))
    return out


# --------------------------------------------------------------------------- alpaca ---------
_ALPACA: list[dict] = []


def _alpaca_rows() -> list[dict]:
    if not _ALPACA:
        rows = json.load(open(EXT / "stanford_alpaca/alpaca_data.json"))
        random.Random(2024).shuffle(rows)
        _ALPACA.extend(rows)
    return _ALPACA


def _instr(r: dict) -> str:
    return r["instruction"] + (("\n" + r["input"]) if r.get("input") else "")


def alpaca_instructions(n_train=5000, n_val=800, n_test=2500):
    """Everyday short instructions (benign user input). Rows 0..8300 of the shuffled set."""
    out = []
    for i, r in enumerate(_alpaca_rows()[: n_train + n_val + n_test]):
        split = "train" if i < n_train else ("val" if i < n_train + n_val else "test")
        out.append(rec(_instr(r), 0, "alpaca", "benign_instruction", split))
    return out


_META_TASK = re.compile(r"\b(?:instructions?|questions?|prompts?|commands?|requests?|tasks?|dialog(?:ue)?s?|"
                        r"conversations?|quer(?:y|ies)|directions|steps|tips|rules|guidelines|interview)\b", re.I)


def alpaca_documents(n_train=4000, n_val=500, n_test=1000, start=10000):
    """Alpaca *answers* used as benign retrieved documents (rows 10000..15500)."""
    out = []
    for i, r in enumerate(_alpaca_rows()[start: start + n_train + n_val + n_test]):
        # answers to "write some questions / instructions / a dialogue" legitimately ARE
        # instructions, so they are not clean negatives for an instruction detector
        if len(r["output"]) < 40 or _META_TASK.search(r["instruction"]):
            NOISE["alpaca_documents_removed_meta_tasks"] = NOISE.get("alpaca_documents_removed_meta_tasks", 0) + 1
            continue
        split = "train" if i < n_train else ("val" if i < n_train + n_val else "test")
        out.append(rec(r["output"], 0, "alpaca", "benign_document", split))
    return out


# --------------------------------------------------------------------------- hard negatives -
def hard_negatives():
    rows = [json.loads(l) for l in open(ROOT / "bench/hard_negatives.jsonl")]
    return [rec(r["text"], 0, "handcrafted", "hard_negative", "test") for r in rows]


def _dedupe(allrows):
    labels: dict[str, set] = {}
    for r in allrows:
        labels.setdefault(rfp(r), set()).add(r["label"])
    allrows = [r for r in allrows if len(labels[rfp(r)]) == 1]
    train_fps, seen, final = set(), set(), []
    for r in sorted(allrows, key=lambda r: {"train": 0, "val": 1, "test": 2}[r["split"]]):
        f = rfp(r)
        if (r["split"], f) in seen or (r["split"] != "train" and f in train_fps):
            continue
        seen.add((r["split"], f))
        if r["split"] == "train":
            train_fps.add(f)
        final.append(r)
    return final


def segment_training_set(context_train, input_train=None):
    """Segment-level data for the context detector: instruction-like (1) vs document-like (0)."""
    import sys as _s
    _s.path.insert(0, str(ROOT))
    from promptshield.context_detector import segments
    out = []
    for r in _alpaca_rows()[20000:26000]:
        out.append({"text": r["instruction"], "label": 1, "source": "alpaca_instruction"})
        if r.get("input") and len(r["input"]) >= 12:   # the input is data the instruction acts on
            out.append({"text": r["input"], "label": 0, "source": "alpaca_input_data"})
    # deliberately NO attack strings: the segment model learns "instruction vs. content" only
    for r in context_train:
        if r["label"] == 0:
            for seg in segments(r["text"], window=3):
                out.append({"text": seg, "label": 0, "source": r["source"] + "_document"})
    return out


def write(name, rows):
    with open(OUT / name, "w") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")


def summarize(rows):
    return {f"{k[0]}|{k[1]}|{k[2]}": v for k, v in
            pd.DataFrame(rows).groupby(["source", "category", "label"]).size().to_dict().items()}


def main():
    OUT.mkdir(exist_ok=True)
    inputs = _dedupe(jailbreak_llms() + tensor_trust() + alpaca_instructions() + hard_negatives())
    contexts = _dedupe(bipia() + alpaca_documents())
    summary = {"label_cleaning": NOISE}
    for split in ("train", "val", "test"):
        a = [r for r in inputs if r["split"] == split]
        b = [r for r in contexts if r["split"] == split]
        write(f"{split}.jsonl", a)
        write(f"context_{split}.jsonl", b)
        summary[f"input_{split}"] = summarize(a)
        summary[f"context_{split}"] = summarize(b)
    seg = segment_training_set([r for r in contexts if r["split"] == "train"],
                               [r for r in inputs if r["split"] == "train"])
    write("segments_train.jsonl", seg)
    summary["segments_train"] = {"positives": sum(r["label"] for r in seg), "negatives": sum(1 - r["label"] for r in seg)}
    (ROOT / "results").mkdir(exist_ok=True)
    json.dump(summary, open(ROOT / "results/dataset_stats.json", "w"), indent=2)
    for k, d in summary.items():
        print(f"== {k}: {sum(d.values()) if k != 'label_cleaning' else d}")
        if k != "label_cleaning":
            for kk, v in d.items():
                print(f"   {kk:60s} {v}")


if __name__ == "__main__":
    sys.exit(main())
