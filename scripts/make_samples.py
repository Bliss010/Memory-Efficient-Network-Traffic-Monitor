"""
make_samples.py
Cut a small, real sample from a converted CTU-13 scenario, around its first botnet activity,
so the demos and the website use real traffic only.

    python scripts/make_samples.py data/ctu13/scenario11.csv data/sample/ctu13_s11_sample.csv --minutes 10

The sample keeps every flow (normal, background and botnet) from one minute before the first
botnet flow until --minutes after it, in time order, in our 7-column CSV format.

Only CTU-13 samples may be committed (CTU-13 allows sharing with attribution).
CAIDA data must never be committed or shared (CAIDA Acceptable Use Agreement).
"""
import argparse
import sys


def main():
    p = argparse.ArgumentParser(description="Cut a real CTU-13 sample around the first botnet activity.")
    p.add_argument("input")
    p.add_argument("output")
    p.add_argument("--minutes", type=float, default=10.0, help="minutes of traffic after the first botnet flow")
    a = p.parse_args()

    first_attack = None
    with open(a.input) as f:
        header = f.readline()
        if not header.startswith("timestamp,"):
            sys.exit("Error: not a converted CSV (run scripts/ctu13_to_csv.py first).")
        for line in f:
            parts = line.rstrip("\n").split(",")
            if len(parts) == 7 and parts[6] == "1":
                first_attack = float(parts[0])
                break
    if first_attack is None:
        sys.exit("Error: no botnet flows (label 1) in this file.")

    start, end = first_attack - 60, first_attack + a.minutes * 60
    kept = attacks = 0
    hosts = set()
    with open(a.input) as f, open(a.output, "w", newline="") as out:
        out.write(f.readline())
        for line in f:
            parts = line.rstrip("\n").split(",")
            if len(parts) != 7:
                continue
            ts = float(parts[0])
            if ts < start:
                continue
            if ts > end:
                break
            out.write(line)
            kept += 1
            if parts[6] == "1":
                attacks += 1
                hosts.add(parts[1])
    print(f"Done: wrote {kept:,} real flows to {a.output} "
          f"({attacks:,} botnet flows from {len(hosts)} infected hosts, {a.minutes:g} minutes after the first one).")


if __name__ == "__main__":
    main()
