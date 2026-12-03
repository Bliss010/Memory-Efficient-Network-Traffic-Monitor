"""Figures for the report and slides. All numbers are copied from our runs of monitor.exe
(mlsweep and bench) on CTU-13 and CAIDA 2026, window 10 s, decision tree depth 6."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

mem = [16, 64, 256, 1024, 4096]
plt.rcParams.update({"font.size": 11, "axes.grid": True, "grid.alpha": 0.3, "figure.dpi": 150})

def save(name):
    plt.tight_layout(); plt.savefig(name); plt.close()

# Fig 1: detection vs memory, train 10 -> test 11
plt.figure(figsize=(6.4, 4))
plt.plot(mem, [0.632, 0.825, 0.825, 0.839, 0.839], "o-", label="Sketch features (Bloom rotate)")
plt.plot(mem, [0.647, 0.747, 0.767, 0.800, 0.800], "s-", label="Sketch features (Bloom never reset)")
plt.axhline(0.800, color="k", ls="--", label="Exact features (5.9 MB)")
plt.xscale("log"); plt.xticks(mem, ["16 KB", "64 KB", "256 KB", "1 MB", "4 MB"]); plt.ylim(0, 1)
plt.xlabel("Sketch memory"); plt.ylabel("Detection F1")
plt.title("Train scenario 10, test scenario 11 (Rbot DDoS)"); plt.legend(loc="lower right")
save("fig1_detection_vs_memory_s11.png")

# Fig 2: cross-botnet, train 10 -> test 9, three Bloom modes
plt.figure(figsize=(6.4, 4))
plt.plot(mem, [0.351, 0.613, 0.641, 0.693, 0.703], "s-", label="Bloom never reset")
plt.plot(mem, [0.072, 0.093, 0.072, 0.107, 0.107], "o-", label="Bloom rotate")
plt.plot(mem, [0.233, 0.092, 0.057, 0.074, 0.073], "^-", label="Bloom reset each window")
plt.axhline(0.704, color="k", ls="--", label="Exact features")
plt.xscale("log"); plt.xticks(mem, ["16 KB", "64 KB", "256 KB", "1 MB", "4 MB"]); plt.ylim(0, 1)
plt.xlabel("Sketch memory"); plt.ylabel("Detection F1")
plt.title("Train scenario 10, test scenario 9 (different botnet: Neris)"); plt.legend(loc="upper left", fontsize=9)
save("fig2_cross_botnet_bloom_modes.png")

# Fig 3: train 9+10 -> test 11
plt.figure(figsize=(6.4, 4))
plt.plot(mem, [0.507, 0.467, 0.806, 0.862, 0.836], "o-", label="Sketch features (Bloom rotate)")
plt.axhline(0.841, color="k", ls="--", label="Exact features")
plt.xscale("log"); plt.xticks(mem, ["16 KB", "64 KB", "256 KB", "1 MB", "4 MB"]); plt.ylim(0, 1)
plt.xlabel("Sketch memory"); plt.ylabel("Detection F1")
plt.title("Train scenarios 9 + 10, test scenario 11"); plt.legend(loc="lower right")
save("fig3_detection_vs_memory_train_9_10.png")

# Fig 4: Bloom filter false "seen" rate vs memory (bench, rotate)
bm = [16, 32, 64, 128, 256, 512, 1024]
bloom = {
    "CTU-13 s11 (107k)": [3.97, 0.42, 0.04, 0, 0, 0, 0],
    "CTU-13 s10 (1.3M)": [0.54, 0.04, 0, 0, 0, 0, 0],
    "CTU-13 s9 (2.1M)": [30.23, 15.32, 9.13, 4.44, 1.22, 0.19, 0.02],
    "CAIDA 2026 (1M)": [92.41, 84.83, 69.65, 42.86, 15.27, 2.88, 0.33],
    "CAIDA 2026 (5M)": [97.79, 95.57, 91.12, 82.22, 64.66, 35.91, 11.04],
    "CAIDA 2026 (10M)": [98.64, 97.27, 94.53, 89.05, 78.10, 56.92, 26.97],
}
plt.figure(figsize=(6.4, 4.2))
for k, v in bloom.items():
    plt.plot(bm, v, "o-" if "CAIDA" in k else "s--", label=k)
plt.xscale("log"); plt.xticks(bm, ["16", "32", "64", "128", "256", "512", "1024"])
plt.xlabel("Total sketch memory (KB)"); plt.ylabel("New connections wrongly called \"seen\" (%)")
plt.title("Bloom filter error vs. memory"); plt.legend(fontsize=8)
save("fig4_bloom_error_vs_memory.png")

# Fig 5: Count-Min average relative error vs memory (log scale)
cms = {
    "CTU-13 s11": [162.05, 75.51, 34.86, 14.88, 6.23, 2.47, 0.84],
    "CTU-13 s10": [1268.06, 569.62, 264.15, 116.97, 52.63, 23.57, 10.07],
    "CTU-13 s9": [2443.60, 1154.26, 552.46, 252.47, 116.68, 54.23, 24.53],
    "CAIDA 1M": [1871.49, 810.40, 342.22, 133.73, 50.79, 18.99, 6.54],
    "CAIDA 5M": [9033.89, 3949.86, 1676.03, 656.54, 253.92, 97.05, 34.95],
    "CAIDA 10M": [17058.07, 7492.53, 3181.04, 1249.29, 486.76, 186.82, 67.52],
}
plt.figure(figsize=(6.4, 4.2))
for k, v in cms.items():
    plt.plot(bm, v, "o-" if "CAIDA" in k else "s--", label=k)
plt.xscale("log"); plt.yscale("log"); plt.xticks(bm, ["16", "32", "64", "128", "256", "512", "1024"])
plt.xlabel("Total sketch memory (KB)"); plt.ylabel("Average relative error (log scale)")
plt.title("Count-Min Sketch error vs. memory"); plt.legend(fontsize=8)
save("fig5_cms_error_vs_memory.png")

# Fig 6: time per record, exact vs approximate (256 KB)
names = ["s11\n107k", "s10\n1.3M", "s9\n2.1M", "CAIDA\n1M", "CAIDA\n5M", "CAIDA\n10M"]
exact = [654.7, 597.2, 923.4, 1102.8, 1098.7, 1107.0]
approx = [690.6, 634.4, 672.2, 705.4, 678.1, 652.4]
x = range(len(names)); w = 0.38
plt.figure(figsize=(6.8, 4))
plt.bar([i - w / 2 for i in x], exact, w, label="Exact (hash table + min-heap)")
plt.bar([i + w / 2 for i in x], approx, w, label="Approximate (sketches, 256 KB)")
plt.xticks(list(x), names); plt.ylabel("Time per record (ns), mean of 5 runs")
plt.title("Processing time: CTU-13 and CAIDA 2026"); plt.legend(fontsize=9)
save("fig6_time_per_record.png")
print("done")
