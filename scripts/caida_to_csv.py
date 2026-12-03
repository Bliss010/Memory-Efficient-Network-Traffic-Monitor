"""
caida_to_csv.py
Convert a CAIDA (or MAWI) .pcap / .pcap.gz file, or just the first part of one, into our CSV format:

    timestamp,src_ip,dst_ip,dst_port,protocol,bytes,label

Handles Ethernet with any number of VLAN tags (802.1Q / QinQ), MPLS label stacks,
PPPoE, Linux cooked captures, and raw IP. Uses only the Python standard library.
CAIDA traffic has no attack labels, so label is always 0.

Usage:
    python tools/caida_to_csv.py part.pcap.gz out.csv --max 1000000
    python tools/caida_to_csv.py part.pcap.gz out.csv --inspect     (look at the packet types only)
"""

import argparse
import gzip
import ipaddress
import struct
import sys
import zlib

DLT_EN10MB = 1                       # Ethernet
DLT_RAW = {12, 14, 101, 228, 229}    # raw IP (IPv4 or IPv6)
DLT_LINUX_SLL = 113                  # Linux cooked capture
DLT_LINUX_SLL2 = 276                 # Linux cooked capture v2
VLAN_TYPES = (0x8100, 0x88A8, 0x9100, 0x9200)
MPLS_TYPES = (0x8847, 0x8848)


def open_capture(path):
    """Open a .pcap or .pcap.gz file. Partial .gz files are fine."""
    if path.endswith(".gz"):
        return gzip.open(path, "rb")
    return open(path, "rb")


def read_exact(f, n):
    """Read n bytes. Return None if the file ends (or a partial .gz runs out)."""
    try:
        data = f.read(n)
    except (EOFError, zlib.error, OSError):
        return None
    if data is None or len(data) < n:
        return None
    return data


def parse_ip(packet):
    """Return (src, dst, proto, dst_port) from a raw IP packet, or None."""
    if len(packet) < 1:
        return None
    version = packet[0] >> 4
    if version == 4 and len(packet) >= 20:
        ihl = (packet[0] & 0x0F) * 4
        proto = packet[9]
        src = str(ipaddress.IPv4Address(packet[12:16]))
        dst = str(ipaddress.IPv4Address(packet[16:20]))
        payload = packet[ihl:]
    elif version == 6 and len(packet) >= 40:
        proto = packet[6]
        src = str(ipaddress.IPv6Address(packet[8:24]))
        dst = str(ipaddress.IPv6Address(packet[24:40]))
        payload = packet[40:]
    else:
        return None
    dst_port = 0
    if proto in (6, 17) and len(payload) >= 4:   # TCP or UDP
        dst_port = struct.unpack("!H", payload[2:4])[0]
    return src, dst, proto, dst_port


def ip_after_ethertype(data, offset, ethertype, depth=0):
    """Follow VLAN / MPLS / PPPoE layers until an IP packet. Returns (packet, reason)."""
    while ethertype in VLAN_TYPES:                       # one or more VLAN tags
        if len(data) < offset + 4:
            return None, "short VLAN"
        ethertype = struct.unpack("!H", data[offset + 2:offset + 4])[0]
        offset += 4
    if ethertype in (0x0800, 0x86DD):
        return data[offset:], None
    if ethertype in MPLS_TYPES:                          # MPLS label stack
        while True:
            if len(data) < offset + 4:
                return None, "short MPLS"
            bottom = data[offset + 2] & 0x01
            offset += 4
            if bottom:
                break
        if len(data) <= offset:
            return None, "short MPLS"
        nibble = data[offset] >> 4
        if nibble in (4, 6):
            return data[offset:], None
        if nibble == 0 and depth == 0 and len(data) >= offset + 4 + 14:   # pseudowire: control word + Ethernet
            inner = offset + 4
            inner_type = struct.unpack("!H", data[inner + 12:inner + 14])[0]
            return ip_after_ethertype(data, inner + 14, inner_type, depth + 1)
        return None, "MPLS payload not IP"
    if ethertype == 0x8864 and len(data) >= offset + 8:  # PPPoE session
        ppp = struct.unpack("!H", data[offset + 6:offset + 8])[0]
        if ppp in (0x0021, 0x0057):
            return data[offset + 8:], None
        return None, f"PPPoE 0x{ppp:04x}"
    return None, f"ethertype 0x{ethertype:04x}"


def extract_ip(linktype, data):
    """Returns (ip_packet, reason_if_skipped)."""
    if linktype == DLT_EN10MB:
        if len(data) < 14:
            return None, "short frame"
        return ip_after_ethertype(data, 14, struct.unpack("!H", data[12:14])[0])
    if linktype in DLT_RAW:
        return data, None
    if linktype == DLT_LINUX_SLL:
        if len(data) < 16:
            return None, "short SLL"
        return ip_after_ethertype(data, 16, struct.unpack("!H", data[14:16])[0])
    if linktype == DLT_LINUX_SLL2:
        if len(data) < 20:
            return None, "short SLL2"
        return ip_after_ethertype(data, 20, struct.unpack("!H", data[0:2])[0])
    return None, f"link type {linktype}"


def convert(in_path, out_path, max_records, inspect):
    f = open_capture(in_path)
    header = read_exact(f, 24)
    if header is None:
        sys.exit("Error: file is empty or not a pcap file.")
    magic = header[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        sys.exit(f"Error: not a classic pcap file (first bytes {magic.hex()}). pcapng is not supported.")
    nanosecond = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(endian + "I", header[20:24])[0]
    print(f"Link type: {linktype}   timestamps: {'nanosecond' if nanosecond else 'microsecond'}")

    written = skipped = seen = 0
    reasons = {}
    first_skipped_hex = None
    out = None if inspect else open(out_path, "w", newline="")
    if out:
        out.write("timestamp,src_ip,dst_ip,dst_port,protocol,bytes,label\n")
    limit_seen = 100000 if inspect else None

    while (max_records is None or written < max_records) and (limit_seen is None or seen < limit_seen):
        rec = read_exact(f, 16)
        if rec is None:
            break
        ts_sec, ts_frac, cap_len, orig_len = struct.unpack(endian + "IIII", rec)
        data = read_exact(f, cap_len)
        if data is None:
            break   # last packet cut off by the partial download (expected)
        seen += 1
        packet, reason = extract_ip(linktype, data)
        parsed = parse_ip(packet) if packet is not None else None
        if parsed is None:
            skipped += 1
            reason = reason or "not IPv4/IPv6"
            reasons[reason] = reasons.get(reason, 0) + 1
            if first_skipped_hex is None:
                first_skipped_hex = data[:48].hex(" ")
            continue
        written += 1
        if out:
            src, dst, proto, dport = parsed
            frac = f"{ts_frac:09d}" if nanosecond else f"{ts_frac:06d}"
            out.write(f"{ts_sec}.{frac},{src},{dst},{dport},{proto},{orig_len},0\n")

    f.close()
    if out:
        out.close()
        print(f"Done: wrote {written:,} records to {out_path} (skipped {skipped:,} of {seen:,} packets).")
    else:
        print(f"Looked at {seen:,} packets: {written:,} readable as IP, {skipped:,} skipped.")
    if reasons:
        print("Skipped packet types:")
        for r, n in sorted(reasons.items(), key=lambda x: -x[1])[:6]:
            print(f"  {r}: {n:,}")
        print(f"First skipped packet (first 48 bytes): {first_skipped_hex}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Convert a CAIDA/MAWI pcap(.gz) to our CSV format.")
    p.add_argument("input")
    p.add_argument("output", nargs="?", default="inspect.csv")
    p.add_argument("--max", type=int, default=None, help="stop after this many records")
    p.add_argument("--inspect", action="store_true", help="only report packet types for the first 100,000 packets")
    a = p.parse_args()
    convert(a.input, a.output, a.max, a.inspect)
