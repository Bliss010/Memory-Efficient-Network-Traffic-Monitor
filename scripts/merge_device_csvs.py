"""
merge_device_csvs.py
Joins the connection-log pieces of each CTU-SME-11 device (written by download_ctu_sme11.ps1 as
DEVICE-<folder>-conn_log.csv) into one time-ordered CSV per device, so each device is one test case.

Only conn.log pieces are used: they are the network flows (one row per connection). The other Zeek logs
(dns, http, ssl, files, weird, x509, ...) describe the same connections again at the application level,
so including them would count connections two or three times.

    python scripts/merge_device_csvs.py data/ctu-sme-11/csv data/ctu-sme-11/devices

Every piece is already sorted by time, so they are merged in one pass (memory stays small).
"""
import glob
import heapq
import os
import sys


def rows(path):
    with open(path) as f:
        header = f.readline()
        if not header.startswith("timestamp,"):
            return
        for line in f:
            if line.strip():
                yield float(line[:line.index(",")]), line


def main():
    if len(sys.argv) != 3:
        sys.exit("Usage: python scripts/merge_device_csvs.py IN_FOLDER OUT_FOLDER")
    src, dst = sys.argv[1], sys.argv[2]
    os.makedirs(dst, exist_ok=True)
    groups, skipped = {}, 0
    for path in sorted(glob.glob(os.path.join(src, "*.csv"))):
        name = os.path.basename(path)
        if "conn_log" not in name and "conn-labeled" not in name and "conn_labeled" not in name:
            skipped += 1                       # dns, http, ssl, ... logs: same connections again
            continue
        device = name.split("-", 1)[0]
        groups.setdefault(device, []).append(path)
    if not groups:
        sys.exit(f"No conn.log CSV files in {src}")
    print(f"Using conn.log pieces only ({skipped} other Zeek log files skipped).")
    for device, parts in groups.items():
        out_path = os.path.join(dst, device + ".csv")
        n = attacks = 0
        with open(out_path, "w", newline="") as out:
            out.write("timestamp,src_ip,dst_ip,dst_port,protocol,bytes,label\n")
            for _, line in heapq.merge(*(rows(p) for p in parts), key=lambda r: r[0]):
                out.write(line)
                n += 1
                attacks += line.rstrip().endswith(",1")
        print(f"{device}: {len(parts)} pieces -> {out_path}: {n:,} flows, {attacks:,} malicious")


if __name__ == "__main__":
    main()
