"""
ctu13_to_csv.py
Convert a CTU-13 .binetflow file into our CSV format:

    timestamp,src_ip,dst_ip,dst_port,protocol,bytes,label

label = 1 if the flow comes FROM an infected (botnet) host,
        0 if CTU-13 labels it Normal (a verified clean host),
        2 if it is Background (not verified either way; processed, but not scored).
Uses only the Python standard library.

Usage:
    python tools/ctu13_to_csv.py data/ctu13/scenario11.binetflow data/ctu13/scenario11.csv
    python tools/ctu13_to_csv.py data/ctu13/scenario9.binetflow data/ctu13/scenario9_1m.csv --max 1000000
"""

import argparse
import sys
from datetime import datetime, timezone

PROTO = {"tcp": 6, "udp": 17, "icmp": 1, "ipv6-icmp": 58, "igmp": 2, "arp": 0, "rtp": 17, "rtcp": 17}


def to_epoch(text):
    """'2011/08/18 10:19:13.328' -> seconds since 1970 (treated as UTC)."""
    text = text.strip()
    for fmt in ("%Y/%m/%d %H:%M:%S.%f", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            pass
    return None


def to_port(text):
    """Ports can be decimal ('80'), hex ('0x0050'), or empty (ICMP)."""
    text = text.strip()
    if not text:
        return 0
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None


def convert(in_path, out_path, max_rows):
    written = bad = attacks = normals = 0
    bots = set()
    with open(in_path, "r", encoding="utf-8", errors="replace") as f, \
         open(out_path, "w", newline="") as out:
        header = f.readline().strip().split(",")
        col = {name.strip(): i for i, name in enumerate(header)}
        needed = ["StartTime", "Proto", "SrcAddr", "DstAddr", "Dport", "TotBytes", "Label"]
        missing = [n for n in needed if n not in col]
        if missing:
            sys.exit(f"Error: missing columns {missing}. Header was: {header}")

        out.write("timestamp,src_ip,dst_ip,dst_port,protocol,bytes,label\n")
        for line in f:
            if max_rows is not None and written >= max_rows:
                break
            parts = line.rstrip("\n").split(",")
            if len(parts) < len(header):
                bad += 1
                continue
            ts = to_epoch(parts[col["StartTime"]])
            port = to_port(parts[col["Dport"]])
            src = parts[col["SrcAddr"]].strip()
            dst = parts[col["DstAddr"]].strip()
            try:
                size = int(parts[col["TotBytes"]])
            except ValueError:
                size = None
            if ts is None or port is None or size is None or not src or not dst:
                bad += 1
                continue
            proto = PROTO.get(parts[col["Proto"]].strip().lower(), 0)
            label_text = parts[col["Label"]]
            if "From-Botnet" in label_text:
                label = 1
                attacks += 1
                bots.add(src)
            elif "Normal" in label_text:
                label = 0
                normals += 1
            else:
                label = 2
            out.write(f"{ts:.6f},{src},{dst},{port},{proto},{size},{label}\n")
            written += 1

    print(f"Done: wrote {written:,} flows to {out_path}")
    print(f"  attack flows (from botnet hosts): {attacks:,} ({100 * attacks / max(written, 1):.2f}%)")
    print(f"  verified normal flows: {normals:,}   background (unverified) flows: {written - attacks - normals:,}")
    print(f"  infected hosts: {len(bots)} -> {', '.join(sorted(bots))}")
    print(f"  skipped bad lines: {bad:,}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Convert CTU-13 .binetflow to our CSV format.")
    p.add_argument("input")
    p.add_argument("output")
    p.add_argument("--max", type=int, default=None, help="stop after this many flows")
    a = p.parse_args()
    convert(a.input, a.output, a.max)
