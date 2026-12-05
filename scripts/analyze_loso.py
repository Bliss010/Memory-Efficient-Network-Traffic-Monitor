"""
analyze_loso.py
Statistics and figures for the leave-one-scenario-out results written by `monitor loso`.

    python scripts/analyze_loso.py results/loso_full.csv
    python scripts/analyze_loso.py results/crosstest_sme11.csv "train CTU-13 2011, test CTU-SME-11 2023"
    (needs pandas, numpy, scipy and matplotlib:  pip install pandas numpy scipy matplotlib)

Writes to results/:
  loso_summary.csv                 one row per memory size and Bloom mode: mean F1 with a 95% CI over the
                                   test scenarios, the paired difference from exact with its CI, a Wilcoxon
                                   signed-rank p-value, and how many scenarios are within 0.02 / worse by 0.05
  figures/fig_loso_difference.png  F1 minus exact F1 against memory, per Bloom mode
  figures/fig_loso_heatmap.png     the same difference for every scenario
  figures/fig_loso_exact_by_scenario.png  exact F1 per scenario
Seeds are averaged within each scenario first, so the confidence intervals are over scenarios
(the larger source of variation), not over hash seeds.
"""
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy import stats

BOTNET = {1: "Neris", 2: "Neris", 3: "Rbot", 4: "Rbot", 5: "Virut", 6: "Menti", 7: "Sogou", 8: "Murlo",
          9: "Neris", 10: "Rbot", 11: "Rbot", 12: "NSIS.ay", 13: "Virut"}
COLOR = {"never": "#B7791F", "rotate": "#0C8577", "reset": "#C8443A", "sliding": "#6E56CF", "stable": "#3A7BD5"}
NAME = {"never": "Never reset", "rotate": "Rotate (two filters)", "reset": "Reset every window",
        "sliding": "Sliding window (S slices)", "stable": "Stable Bloom filter"}


def load(path):
    """Reads the CSV, repairing a row that a stopped run may have glued to the next one."""
    with open(path, newline="") as f:
        lines = f.read().replace("\r", "").split("\n")
    header, rows = lines[0].split(","), []
    for ln in lines[1:]:
        if not ln:
            continue
        p = ln.split(",")
        if len(p) == 29:
            tail = p[14]
            cut = tail.find("scenario")
            p = p[:14] + [tail[:cut]]
        if len(p) == 15:
            rows.append(p)
    d = pd.DataFrame(rows, columns=header)
    for c in header[2:]:
        if c != "bloom":
            d[c] = pd.to_numeric(d[c])
    d = d.drop_duplicates(subset=["test", "side", "memory_kb", "bloom", "seed", "offset"], keep="last")
    numbered = d.test.str.fullmatch(r"scenario\d+").all()
    d["n"] = d.test.str.replace("scenario", "").astype(int) if numbered else d.test   # CTU-13 numbers or device names
    return d


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "results/loso_full.csv"
    out = os.path.dirname(path) or "."
    stem = os.path.splitext(os.path.basename(path))[0]
    figs = os.path.join(out, "figures", stem) if stem != "loso_full" else os.path.join(out, "figures")
    os.makedirs(figs, exist_ok=True)
    d = load(path)
    ex = d[d.side == "exact"].groupby("n").f1.mean()
    ap = d[d.side == "approx"].groupby(["memory_kb", "bloom", "n"]).f1.mean()
    mems = sorted(d[d.side == "approx"].memory_kb.unique())
    modes = [b for b in ("reset", "rotate", "never", "sliding", "stable") if b in set(d[d.side == "approx"].bloom)]
    labels = [f"{m // 1024} MB" if m >= 1024 else f"{m} KB" for m in mems]
    k = len(ex)
    t = stats.t.ppf(0.975, k - 1)

    rows = []
    for (mem, bloom), s in ap.groupby(level=[0, 1]):
        s = s.droplevel([0, 1]).reindex(ex.index)
        diff = s - ex
        p = stats.wilcoxon(s, ex).pvalue if (diff != 0).any() else 1.0
        rows.append(dict(memory_kb=mem, bloom=bloom, mean_f1=s.mean(), ci=t * s.std(ddof=1) / np.sqrt(k),
                         diff_vs_exact=diff.mean(), diff_ci=t * diff.std(ddof=1) / np.sqrt(k), wilcoxon_p=p,
                         scenarios_within_0_02=int((diff >= -0.02).sum()), scenarios_worse_by_0_05=int((diff < -0.05).sum())))
    summary = pd.DataFrame(rows).sort_values(["bloom", "memory_kb"])
    summary_path = os.path.join(out, ("loso" if stem == "loso_full" else stem) + "_summary.csv")
    summary.to_csv(summary_path, index=False)
    print(f"Exact: mean F1 {ex.mean():.3f} +/- {t * ex.std(ddof=1) / np.sqrt(k):.3f} over {k} scenarios\n")
    print(summary.round(3).to_string(index=False))

    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False})
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    for b, o in [(b, (i - (len(modes) - 1) / 2) * 0.06) for i, b in enumerate(modes)]:
        diffs = [ap.loc[(m, b)].reindex(ex.index) - ex for m in mems]
        ax.errorbar(np.log2(mems) + o, [x.mean() for x in diffs], yerr=[t * x.std(ddof=1) / np.sqrt(k) for x in diffs],
                    color=COLOR[b], marker="o", ms=5, lw=2, capsize=3, label=NAME[b])
    ax.axhline(0, color="#2F4B7C", lw=1.2, ls="--")
    ax.set_xticks(np.log2(mems)); ax.set_xticklabels(labels)
    ax.set_xlabel("Sketch memory"); ax.set_ylabel("F1 minus exact F1")
    title = sys.argv[2] if len(sys.argv) > 2 else f"{k} CTU-13 scenarios (leave-one-scenario-out)"
    ax.set_title(f"Detection vs exact counting, {title}\n(mean and 95% CI over test captures)", fontsize=10)
    ax.legend(frameon=False, fontsize=9, loc="lower right"); ax.grid(axis="y", color="#E6ECF2")
    fig.tight_layout(); fig.savefig(os.path.join(figs, "fig_loso_difference.png"), dpi=200); plt.close(fig)

    order = ex.sort_values().index
    fig, axs = plt.subplots(1, len(modes), figsize=(3.4 * len(modes) + 0.4, 4.6), sharey=True, squeeze=False)
    axs = axs[0]
    for ax, b in zip(axs, modes):
        M = np.array([[ap.loc[(m, b)].reindex(ex.index)[n] - ex[n] for m in mems] for n in order])
        im = ax.imshow(M, cmap="RdBu", vmin=-0.3, vmax=0.3, aspect="auto")
        ax.set_xticks(range(len(mems))); ax.set_xticklabels(labels, rotation=45, ha="right", fontsize=8.5)
        ax.set_title(NAME[b], fontsize=10)
        for i in range(M.shape[0]):
            for j in range(M.shape[1]):
                ax.text(j, i, f"{M[i, j]:+.2f}", ha="center", va="center", fontsize=6.8,
                        color="white" if abs(M[i, j]) > 0.18 else "#14233A")
    axs[0].set_yticks(range(len(order)))
    axs[0].set_yticklabels([(f"S{n} {BOTNET.get(n, '')}" if isinstance(n, (int, np.integer)) else str(n)) + f" ({ex[n]:.2f})" for n in order], fontsize=8.5)
    fig.colorbar(im, ax=axs, shrink=0.8).set_label("F1 minus exact F1")
    fig.suptitle("Where the sketches match exact counting, per scenario (exact F1 in brackets)", fontsize=10.5)
    fig.savefig(os.path.join(figs, "fig_loso_heatmap.png"), dpi=200, bbox_inches="tight"); plt.close(fig)

    fig, ax = plt.subplots(figsize=(6.4, 3.4))
    o = ex.sort_values()
    ax.barh([f"S{n} {BOTNET.get(n, '')}" if isinstance(n, (int, np.integer)) else str(n) for n in o.index], o.values, color="#2F4B7C")
    for i, v in enumerate(o.values):
        ax.text(v + 0.01, i, f"{v:.2f}", va="center", fontsize=8.5)
    ax.set_xlim(0, 1); ax.set_xlabel("F1, exact counting (trained on the other scenarios)")
    ax.set_title("Some botnets are hard for every method", fontsize=10); ax.grid(axis="x", color="#E6ECF2")
    fig.tight_layout(); fig.savefig(os.path.join(figs, "fig_loso_exact_by_scenario.png"), dpi=200); plt.close(fig)
    print(f"\nSaved {summary_path} and three figures in {figs}")


if __name__ == "__main__":
    main()
