import argparse, csv, sys
from datetime import datetime, timezone

# TII-SSRC-23 (CICFlowMeter format) -> our CSV, sorted by time.
# label = 1 if Label is not "Benign".
# Usage: python tools\tii_to_csv.py data\tiissrc23\data.csv data\tiissrc23\tii.csv [--every 2]

def to_epoch(text):
    for fmt in ("%d/%m/%Y %I:%M:%S %p", "%d/%m/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text.strip(), fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            pass
    return None

def convert(in_path, out_path, every):
    rows, bad, seen, attacks = [], 0, 0, 0
    types = {}
    with open(in_path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        header = [h.strip() for h in next(reader)]
        col = {h: i for i, h in enumerate(header)}
        need = ["Src IP", "Dst IP", "Dst Port", "Protocol", "Timestamp",
                "Total Length of Fwd Packet", "Total Length of Bwd Packet", "Label"]
        missing = [n for n in need if n not in col]
        if missing:
            sys.exit(f"Error: missing columns {missing}")
        sub = col.get("Traffic Type")
        for parts in reader:
            seen += 1
            if every > 1 and seen % every:
                continue
            try:
                ts = to_epoch(parts[col["Timestamp"]])
                port = int(float(parts[col["Dst Port"]]))
                proto = int(float(parts[col["Protocol"]]))
                size = int(float(parts[col["Total Length of Fwd Packet"]]) + float(parts[col["Total Length of Bwd Packet"]]))
                src, dst = parts[col["Src IP"]].strip(), parts[col["Dst IP"]].strip()
            except (ValueError, IndexError):
                bad += 1
                continue
            if ts is None or not src or not dst or not 0 <= port <= 65535 or size < 0:
                bad += 1
                continue
            label = 0 if parts[col["Label"]].strip().lower() == "benign" else 1
            attacks += label
            if sub is not None:
                key = f"{parts[col['Label']].strip()} / {parts[sub].strip()}"
                types[key] = types.get(key, 0) + 1
            rows.append((ts, f"{ts:.6f},{src},{dst},{port},{proto},{size},{label}\n"))
            if seen % 1000000 == 0:
                print(f"  read {seen:,} rows ...", flush=True)
    print(f"Sorting {len(rows):,} flows by time ...", flush=True)
    rows.sort(key=lambda r: r[0])
    with open(out_path, "w", newline="") as out:
        out.write("timestamp,src_ip,dst_ip,dst_port,protocol,bytes,label\n")
        for _, line in rows:
            out.write(line)
    print(f"Done: wrote {len(rows):,} flows to {out_path}")
    print(f"  attack flows: {attacks:,} ({100 * attacks / max(len(rows), 1):.1f}%)   skipped bad rows: {bad:,}")
    print("  traffic types:")
    for k, n in sorted(types.items(), key=lambda x: -x[1]):
        print(f"    {k}: {n:,}")

p = argparse.ArgumentParser()
p.add_argument("input")
p.add_argument("output")
p.add_argument("--every", type=int, default=1, help="keep every Nth row (2 = half the file)")
a = p.parse_args()
convert(a.input, a.output, a.every)
