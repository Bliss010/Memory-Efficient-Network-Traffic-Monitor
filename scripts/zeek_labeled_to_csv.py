"""
zeek_labeled_to_csv.py
Labeled Zeek conn logs (Stratosphere Lab: CTU-IDSEVAL-6, CTU-SME-11, IoT-23) -> our 7-column CSV, sorted by time.

    python scripts/zeek_labeled_to_csv.py data/idseval6/zeek/ctu-idseval-6-malicious-malware-1.conn-labeled.log data/idseval6/malware1.csv
    python scripts/zeek_labeled_to_csv.py "data/idseval6/zeek/*.log" data/idseval6/csv/     (every file, one CSV each)

Labels: Malicious -> 1, Benign -> 0, Background (or anything else) -> 2.
The label column is found from the "#fields" header ("label"); if a file has more columns than its header
names (as in IoT-23, where label and detailed-label share the last header column), the label is taken from
the second-last column. bytes = orig_bytes + resp_bytes ("-" counts as 0).
"""
import argparse
import glob
import heapq
import os
import sys
import tempfile


def label_value(text):
    t = text.strip().lower()
    if t.startswith("malicious"):
        return 1
    if t.startswith("benign"):
        return 0
    return 2


def number(text, default=0.0):
    try:
        return float(text)
    except ValueError:
        return default


PROTO = {"tcp": 6, "udp": 17, "icmp": 1, "icmp6": 58}


CHUNK = 1_000_000   # flows sorted in memory at a time; bigger logs are sorted in chunks on disk and merged


def _write_chunk(rows, tmpdir, chunks):
    rows.sort(key=lambda r: r[0])
    path = os.path.join(tmpdir, f"chunk{len(chunks)}.csv")
    with open(path, "w", newline="") as f:
        for _, line in rows:
            f.write(line)
    chunks.append(path)
    rows.clear()


def _read_chunk(path):
    with open(path) as f:
        for line in f:
            yield float(line[:line.index(",")]), line


def convert(path, out_path):
    fields, rows = None, []
    tmpdir = tempfile.mkdtemp(prefix="zeek_", dir=os.path.dirname(os.path.abspath(out_path)) or ".")
    chunks = []
    kept = 0
    first_ts = last_ts = None
    bad = 0
    counts = {0: 0, 1: 0, 2: 0}
    attackers, sources = set(), set()
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line:
                continue
            if line.startswith("#"):
                if line.startswith("#fields"):
                    fields = line.split("\t")[1:]
                continue
            if fields is None:
                bad += 1
                continue
            parts = line.split("\t")
            col = {name: i for i, name in enumerate(fields)}
            try:
                ts = float(parts[col["ts"]])
                src, dst = parts[col["id.orig_h"]], parts[col["id.resp_h"]]
                port = int(number(parts[col["id.resp_p"]]))
                proto = PROTO.get(parts[col["proto"]].lower(), 0) if "proto" in col else 0
                size = int(number(parts[col["orig_bytes"]]) + number(parts[col["resp_bytes"]])) if "orig_bytes" in col else 0
                if "label" in col and col["label"] < len(parts) and len(parts) == len(fields):
                    lab = label_value(parts[col["label"]])
                elif len(parts) > len(fields):          # label and detailed label after the named columns
                    lab = label_value(parts[-2])
                else:
                    tail = parts[-1].split()
                    lab = label_value(tail[-2] if len(tail) >= 2 else tail[-1])
            except (KeyError, IndexError, ValueError):
                bad += 1
                continue
            if not src or not dst or src == "-" or not 0 <= port <= 65535:
                bad += 1
                continue
            counts[lab] += 1
            sources.add(src)
            if lab == 1:
                attackers.add(src)
            rows.append((ts, f"{ts:.6f},{src},{dst},{port},{proto},{size},{lab}\n"))
            kept += 1
            first_ts = ts if first_ts is None else min(first_ts, ts)
            last_ts = ts if last_ts is None else max(last_ts, ts)
            if len(rows) >= CHUNK:
                _write_chunk(rows, tmpdir, chunks)
    try:
        if rows:
            _write_chunk(rows, tmpdir, chunks)
        with open(out_path, "w", newline="") as out:
            out.write("timestamp,src_ip,dst_ip,dst_port,protocol,bytes,label\n")
            for _, line in heapq.merge(*(_read_chunk(c) for c in chunks), key=lambda r: r[0]):
                out.write(line)
    finally:
        for c in chunks:
            if os.path.exists(c):
                os.remove(c)
        os.rmdir(tmpdir)
    span = (last_ts - first_ts) if kept else 0
    print(f"{os.path.basename(path)} -> {out_path}: {kept:,} flows over {span:,.0f} s; "
          f"malicious {counts[1]:,}, benign {counts[0]:,}, background {counts[2]:,}; bad lines {bad:,}")
    print(f"    sources {len(sources):,}; sources sending malicious flows: {' '.join(sorted(attackers)[:6]) or '(none)'}"
          f"{' ...' if len(attackers) > 6 else ''}")
    return kept


def main():
    p = argparse.ArgumentParser(description="Convert labeled Zeek conn logs to our CSV.")
    p.add_argument("input", help="a log file, or a quoted wildcard such as \"zeek/*.log\"")
    p.add_argument("output", help="a CSV file, or a folder (ending in / or \\) for one CSV per input file")
    a = p.parse_args()
    files = sorted(glob.glob(a.input)) or ([a.input] if os.path.exists(a.input) else [])
    if not files:
        sys.exit(f"Error: no file matches {a.input}")
    to_folder = a.output.endswith(("/", "\\")) or len(files) > 1
    if to_folder:
        os.makedirs(a.output, exist_ok=True)
    for path in files:
        name = os.path.basename(path)
        for ext in (".conn-labeled.log", ".conn.log.labeled", ".log.labeled", ".log"):
            if name.endswith(ext):
                name = name[: -len(ext)]
                break
        convert(path, os.path.join(a.output, name + ".csv") if to_folder else a.output)


if __name__ == "__main__":
    main()
