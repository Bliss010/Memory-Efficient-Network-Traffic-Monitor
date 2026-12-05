"""
build_sme11_devices.py
Builds one time-ordered CSV per CTU-SME-11 device directly from ALL of its labeled connection logs
(every day folder) already extracted by download_ctu_sme11.ps1 into data/ctu-sme-11/zeek/<device>/...

    python scripts/build_sme11_devices.py
    python scripts/build_sme11_devices.py data/ctu-sme-11/zeek data/ctu-sme-11/devices

Disk-light: flows from all of a device's days are sorted in chunks of 1 million, the chunks are merged straight
into the device CSV, and then deleted (no per-day copies). Peak extra space is about twice the device CSV.
Only connection logs (conn*labeled*) are used; the other Zeek logs describe the same connections again.
A finished device is skipped when you run the script again. It stops before the disk is nearly full.
"""
import glob
import heapq
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from zeek_labeled_to_csv import PROTO, label_value, number  # noqa: E402

CHUNK = 1_000_000
MIN_FREE_GB = 1.5


def flows(path, stats):
    """Yields (timestamp, csv line, label) for every valid flow of a labeled Zeek conn log."""
    fields = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line:
                continue
            if line.startswith("#"):
                if line.startswith("#fields"):
                    fields = line.split("\t")[1:]
                    col = {name: i for i, name in enumerate(fields)}
                continue
            if fields is None:
                stats["bad"] += 1
                continue
            parts = line.split("\t")
            try:
                ts = float(parts[col["ts"]])
                src, dst = parts[col["id.orig_h"]], parts[col["id.resp_h"]]
                port = int(number(parts[col["id.resp_p"]]))
                proto = PROTO.get(parts[col["proto"]].lower(), 0) if "proto" in col else 0
                size = int(number(parts[col["orig_bytes"]]) + number(parts[col["resp_bytes"]])) if "orig_bytes" in col else 0
                if "label" in col and len(parts) == len(fields):
                    lab = label_value(parts[col["label"]])
                elif len(parts) > len(fields):
                    lab = label_value(parts[-2])
                else:
                    tail = parts[-1].split()
                    lab = label_value(tail[-2] if len(tail) >= 2 else tail[-1])
            except (KeyError, IndexError, ValueError):
                stats["bad"] += 1
                continue
            if not src or not dst or src == "-" or not 0 <= port <= 65535:
                stats["bad"] += 1
                continue
            yield ts, f"{ts:.6f},{src},{dst},{port},{proto},{size},{lab}\n", lab


def read_chunk(path):
    with open(path) as f:
        for line in f:
            yield float(line[:line.index(",")]), line


def free_gb(path):
    p = os.path.abspath(path)
    while not os.path.isdir(p):          # a file that does not exist yet: use its folder
        p = os.path.dirname(p)
    return shutil.disk_usage(p).free / 1e9


def build_device(device, root, out_path):
    logs = sorted(p for p in glob.glob(os.path.join(root, "**", "*"), recursive=True)
                  if os.path.isfile(p) and os.path.basename(p).startswith("conn") and "labeled" in os.path.basename(p))
    if not logs:
        print(f"{device}: no connection logs found")
        return
    print(f"\n{device}: {len(logs)} connection log(s)")
    tmpdir = tempfile.mkdtemp(prefix=f"build_{device}_", dir=os.path.dirname(os.path.abspath(out_path)))
    chunks, rows = [], []
    totals = {0: 0, 1: 0, 2: 0}
    ok = False
    try:
        for log in logs:
            stats = {"bad": 0}
            day = {0: 0, 1: 0, 2: 0}
            for ts, line, lab in flows(log, stats):
                rows.append((ts, line))
                day[lab] += 1
                if len(rows) >= CHUNK:
                    if free_gb(out_path) < MIN_FREE_GB:
                        raise OSError("disk nearly full")
                    rows.sort(key=lambda r: r[0])
                    path = os.path.join(tmpdir, f"chunk{len(chunks)}.csv")
                    with open(path, "w", newline="") as f:
                        f.writelines(l for _, l in rows)
                    chunks.append(path)
                    rows.clear()
                    print(f"    ... {len(chunks)} million flows so far", flush=True)
            for k in day:
                totals[k] += day[k]
            print(f"  {os.path.relpath(log, root)}: {sum(day.values()):,} flows "
                  f"(malicious {day[1]:,}, benign {day[0]:,}, background {day[2]:,}); bad lines {stats['bad']:,}", flush=True)
        if rows:
            rows.sort(key=lambda r: r[0])
            path = os.path.join(tmpdir, f"chunk{len(chunks)}.csv")
            with open(path, "w", newline="") as f:
                f.writelines(l for _, l in rows)
            chunks.append(path)
            rows.clear()
        partial = out_path + ".part"
        n, first, last = 0, None, None
        with open(partial, "w", newline="") as out:
            out.write("timestamp,src_ip,dst_ip,dst_port,protocol,bytes,label\n")
            for ts, line in heapq.merge(*(read_chunk(c) for c in chunks), key=lambda r: r[0]):
                out.write(line)
                n += 1
                first = ts if first is None else first
                last = ts
                if n % 5_000_000 == 0 and free_gb(out_path) < MIN_FREE_GB:
                    raise OSError("disk nearly full")
        os.replace(partial, out_path)
        ok = True
        days = (last - first) / 86400 if n else 0
        print(f"==> {device}: {n:,} flows over {days:.1f} days; malicious {totals[1]:,}, benign {totals[0]:,}, "
              f"background {totals[2]:,} -> {out_path}")
    except OSError as e:
        print(f"!! {device}: stopped ({e}); free some space and run again. Nothing finished was lost.")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
        if not ok and os.path.exists(out_path + ".part"):
            os.remove(out_path + ".part")


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else os.path.join("data", "ctu-sme-11", "zeek")
    dst = sys.argv[2] if len(sys.argv) > 2 else os.path.join("data", "ctu-sme-11", "devices")
    os.makedirs(dst, exist_ok=True)
    devices = sorted(d for d in os.listdir(src) if os.path.isdir(os.path.join(src, d)))
    if not devices:
        sys.exit(f"No device folders in {src}")
    for device in devices:
        out_path = os.path.join(dst, device + ".csv")
        marker = out_path + ".complete"
        if os.path.exists(marker) and os.path.exists(out_path):
            print(f"{device}: already built ({out_path})")
            continue
        build_device(device, os.path.join(src, device), out_path)
        if os.path.exists(out_path) and not os.path.exists(out_path + ".part"):
            open(marker, "w").close()
    print(f"\nFree space now: {free_gb(dst):.1f} GB")


if __name__ == "__main__":
    main()
