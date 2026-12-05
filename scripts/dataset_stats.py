"""
dataset_stats.py
Summarises converted datasets (our 7-column CSV) for the data table of the report and paper,
and as a sanity check before running experiments.

    python scripts/dataset_stats.py data/ctu13/*.csv data/tiissrc23/tii.csv
    python scripts/dataset_stats.py data/ctu13/*.csv --out results/dataset_stats.csv

For each file: records, bad lines, duration, records per second, labels (botnet / verified normal /
background), distinct sources, infected hosts (sources that sent labeled attack flows), records out of
time order, and the most common /16 networks of the sources (a hint for --local-net).
Uses the standard library only. On Windows, wildcards are expanded by the script itself.
"""
import argparse
import csv
import glob
import os
import sys
from collections import Counter


def summarise(path):
    labels = Counter()
    sources = set()
    attack_by_src = Counter()
    nets = Counter()
    records = bad = out_of_order = 0
    first = last = prev = None
    with open(path, newline="") as f:
        header = f.readline()
        if not header.startswith("timestamp,"):
            return None
        for line in f:
            parts = line.rstrip("\r\n").split(",")
            if len(parts) != 7:
                bad += 1
                continue
            try:
                ts = float(parts[0])
                label = int(parts[6])
            except ValueError:
                bad += 1
                continue
            records += 1
            if prev is not None and ts < prev:
                out_of_order += 1
            prev = ts
            first = ts if first is None else min(first, ts)
            last = ts if last is None else max(last, ts)
            src = parts[1]
            sources.add(src)
            labels[label] += 1
            if label == 1:
                attack_by_src[src] += 1
            octets = src.split(".")
            if len(octets) == 4:
                nets[octets[0] + "." + octets[1] + ".0.0/16"] += 1
    duration = (last - first) if records else 0.0
    return {
        "file": os.path.basename(path),
        "records": records,
        "bad_lines": bad,
        "duration_s": round(duration, 3),
        "records_per_s": round(records / duration, 1) if duration > 0 else 0,
        "botnet_flows": labels[1],
        "normal_flows": labels[0],
        "background_flows": labels[2],
        "attack_share_pct": round(100.0 * labels[1] / records, 2) if records else 0,
        "sources": len(sources),
        "infected_hosts": len(attack_by_src),
        "top_infected": " ".join(ip for ip, _ in attack_by_src.most_common(5)),
        "out_of_order": out_of_order,
        "top_networks": " ".join(n for n, _ in nets.most_common(3)),
    }


def main():
    p = argparse.ArgumentParser(description="Summarise converted datasets.")
    p.add_argument("files", nargs="+")
    p.add_argument("--out", help="also write the table as CSV")
    a = p.parse_args()
    paths = []
    for pattern in a.files:
        matches = glob.glob(pattern)
        paths.extend(sorted(matches) if matches else [pattern])
    seen = set()
    paths = [x for x in paths if not (os.path.abspath(x) in seen or seen.add(os.path.abspath(x)))]
    rows = []
    for path in paths:
        if not os.path.exists(path):
            print(f"Skipping {path}: file not found", file=sys.stderr)
            continue
        print(f"Reading {path} ...", file=sys.stderr)
        r = summarise(path)
        if r is None:
            print(f"Skipping {path}: not a converted CSV (no 'timestamp,' header)", file=sys.stderr)
            continue
        rows.append(r)
    if not rows:
        sys.exit("No converted datasets found.")
    cols = ["file", "records", "duration_s", "records_per_s", "botnet_flows", "normal_flows", "background_flows",
            "attack_share_pct", "sources", "infected_hosts", "out_of_order", "bad_lines"]
    widths = {c: max(len(c), *(len(f"{r[c]:,}" if isinstance(r[c], int) else str(r[c])) for r in rows)) for c in cols}
    fmt = lambda v: f"{v:,}" if isinstance(v, int) else str(v)
    print("  ".join(c.rjust(widths[c]) if c != "file" else c.ljust(widths[c]) for c in cols))
    for r in rows:
        print("  ".join(fmt(r[c]).rjust(widths[c]) if c != "file" else r[c].ljust(widths[c]) for c in cols))
    print()
    for r in rows:
        print(f"{r['file']}: infected hosts {r['top_infected'] or '(none labeled)'}; common source networks {r['top_networks']}")
    if a.out:
        with open(a.out, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)
        print(f"\nSaved {a.out}")


if __name__ == "__main__":
    main()
