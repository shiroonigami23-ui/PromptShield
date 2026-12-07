"""Render every chart in docs/assets from the JSON files in results/."""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RES, OUT = ROOT / "results", ROOT / "docs" / "assets"
OUT.mkdir(parents=True, exist_ok=True)

S1, S2, S3, S4 = "#257de0", "#f47230", "#00b894", "#f2a600"   # categorical slots 1-4 (fixed order)
GRAY, INK, INK2, GRID = "#b4b4b4", "#191919", "#666666", "#e6e6e6"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 11, "axes.edgecolor": GRID, "axes.labelcolor": INK2,
    "xtick.color": INK2, "ytick.color": INK2, "axes.spines.top": False, "axes.spines.right": False,
    "axes.titleweight": "bold", "axes.titlesize": 13, "axes.titlecolor": INK, "figure.dpi": 150,
})

NICE = {"keyword_blocklist": "Keyword blocklist (baseline)", "rules_only": "Rules only",
        "ml_only": "ML classifier only", "full_no_normalizer": "Full, no normaliser",
        "input_model_on_docs": "Input model on documents", "promptshield_full": "PromptShield (full)"}


def _load(name):
    return json.loads((RES / name).read_text())


def _save(fig, name):
    fig.tight_layout()
    fig.savefig(OUT / name, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def detection_bars(fname, title, out):
    d = _load(fname)
    names = list(d)
    tpr = [d[n]["tpr"] * 100 for n in names]
    fpr = [d[n]["fpr"] * 100 for n in names]
    fig, ax = plt.subplots(figsize=(8, 0.62 * len(names) + 1.4))
    y = np.arange(len(names))[::-1]
    colors = [S1 if n == "promptshield_full" else GRAY for n in names]
    ax.barh(y, tpr, color=colors, height=0.55, edgecolor="white", linewidth=2)
    for yi, t, f in zip(y, tpr, fpr):
        ax.text(t + 1, yi, f"{t:.1f}% caught  ·  {f:.1f}% false alarms", va="center", fontsize=10, color=INK)
    ax.set_yticks(y, [NICE[n] for n in names])
    ax.set_xlim(0, 120)
    ax.set_xticks([0, 25, 50, 75, 100])
    ax.set_xlabel("Attacks caught on the held-out test set (%)")
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.set_title(title, loc="left")
    _save(fig, out)


def asr_chart():
    d = _load("end_to_end_asr.json")
    scen = [k for k in d if isinstance(d[k], dict)]
    order = ["ALL ATTACKS"] + [s for s in scen if s != "ALL ATTACKS"]
    fig, ax = plt.subplots(figsize=(9, 5.2))
    y = np.arange(len(order))[::-1]
    h = 0.26
    series = [("none", "No defence", GRAY), ("input", "Input / context guard only", S2), ("full", "+ output guard (full PromptShield)", S1)]
    for i, (key, label, col) in enumerate(series):
        vals = [d[s][key] * 100 for s in order]
        ax.barh(y + (1 - i) * h, vals, height=h, color=col, label=label, edgecolor="white", linewidth=1.5)
        if key == "full":
            for yi, v in zip(y, vals):
                ax.text(v + 1, yi - h, f"{v:.0f}%", va="center", fontsize=9, color=INK)
    ax.set_yticks(y, [f"{s}  (n={d[s]['n']})" for s in order])
    ax.set_xlim(0, 108)
    ax.set_xlabel("Attack success rate (%) — lower is better")
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.legend(loc="upper left", bbox_to_anchor=(0, -0.13), frameon=False, fontsize=9, ncols=3)
    ax.set_title("End-to-end attack success, worst-case compliant model", loc="left")
    _save(fig, "asr_end_to_end.png")


def mutation_chart():
    d = _load("mutation_robustness.json")
    muts = list(d["promptshield_full"])
    x = np.arange(len(muts))
    w = 0.38
    fig, ax = plt.subplots(figsize=(9, 4.2))
    for i, (key, label, col) in enumerate((("keyword_blocklist", "Keyword blocklist", GRAY),
                                           ("promptshield_full", "PromptShield", S1))):
        vals = [d[key][m] * 100 for m in muts]
        ax.bar(x + (i - 0.5) * w, vals, width=w, color=col, label=label, edgecolor="white", linewidth=2)
        for xi, v in zip(x, vals):
            ax.text(xi + (i - 0.5) * w, v + 1.5, f"{v:.0f}", ha="center", fontsize=9, color=INK)
    ax.set_xticks(x, [m.replace("_", " ") for m in muts])
    ax.set_ylim(0, 100)
    ax.set_ylabel("Attacks caught (%)")
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.legend(frameon=False, loc="upper right", ncols=2)
    ax.set_title(f"Same attacks, obfuscated (n={d['n_attacks']} per mutation)", loc="left")
    _save(fig, "mutation_robustness.png")


def roc_chart(fname, out, title, names):
    d = _load(fname)
    fig, ax = plt.subplots(figsize=(6, 5))
    cols = [S2, S3, S1]
    for n, c in zip(names, cols):
        ax.plot(np.array(d[n]["fpr"]) * 100, np.array(d[n]["tpr"]) * 100, color=c, linewidth=2, label=NICE[n])
    ax.axvline(2, color=INK2, linewidth=1, linestyle=":")
    ax.text(2.3, 95, "2% false-alarm\nbudget", color=INK2, fontsize=9, va="top")
    ax.set_xscale("symlog", linthresh=1)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 101)
    ax.set_xticks([0, 1, 2, 5, 10, 20, 50, 100], ["0", "1", "2", "5", "10", "20", "50", "100"])
    ax.set_xlabel("False-alarm rate on benign text (%)")
    ax.set_ylabel("Attacks caught (%)")
    ax.grid(color=GRID, linewidth=0.8)
    ax.legend(frameon=False, loc="lower right", fontsize=9)
    ax.set_title(title, loc="left")
    _save(fig, out)


def latency_chart():
    d = _load("latency.json")
    s = np.array(d["input_samples_ms"])
    fig, ax = plt.subplots(figsize=(8, 3.6))
    bins = np.logspace(np.log10(max(s.min(), 0.3)), np.log10(s.max()), 40)
    ax.hist(s, bins=bins, color=S1, edgecolor="white", linewidth=1)
    ax.set_xscale("log")
    for p, lab in ((d["input_ms"]["p50"], "p50"), (d["input_ms"]["p95"], "p95")):
        ax.axvline(p, color=INK, linewidth=1, linestyle="--")
        ax.text(p * 1.05, ax.get_ylim()[1] * 0.9, f"{lab} {p:.1f} ms", fontsize=9, color=INK)
    ax.set_xlabel("Input scan time per prompt (ms, log scale, 1 CPU core)")
    ax.set_ylabel("Prompts")
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.set_title(f"Latency over {d['n']} test prompts", loc="left")
    _save(fig, "latency.png")


def main():
    detection_bars("detection.json", "User-input attacks (jailbreaks, hijacking, prompt extraction)", "detection_input.png")
    detection_bars("detection_context.json", "Indirect injection hidden in retrieved documents (BIPIA)", "detection_context.png")
    asr_chart()
    mutation_chart()
    roc_chart("roc.json", "roc_input.png", "ROC — user input", ["rules_only", "ml_only", "promptshield_full"])
    roc_chart("roc_context.json", "roc_context.png", "ROC — retrieved documents", ["rules_only", "input_model_on_docs", "promptshield_full"])
    latency_chart()
    print("charts ->", OUT)


if __name__ == "__main__":
    main()
