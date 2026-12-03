"""
End-to-end tests: runs the real monitor program on the test files and through the menu,
then writes results/test_results.md (Test | Feature | Expected | Actual | Pass/Fail).
Also runs the C++ unit tests (run_tests / run_tests.exe) and includes their summary.

Usage (from the repository root, after building monitor and run_tests):
    python tests/run_tests.py
"""
import os
import re
import subprocess
import sys

EXE = ".exe" if os.name == "nt" else ""
MONITOR = os.path.join(".", "monitor" + EXE)
UNIT = os.path.join(".", "run_tests" + EXE)
DATA = os.path.join("tests", "test_data")
rows = []


def run(args, stdin_text=None):
    p = subprocess.run([MONITOR] + args, input=stdin_text, capture_output=True, text=True, timeout=120)
    return p.stdout + p.stderr


def record(test_id, feature, expected, actual, ok):
    rows.append((test_id, feature, expected, actual, "Pass" if ok else "Fail"))
    print(f"{'PASS' if ok else 'FAIL'}  {test_id}: {feature}  ->  {actual}")


def top_counts(out, side="exact"):
    block = out.split(f"devices ({side})")[1].split("\n\n")[0]
    return [(m.group(1), int(m.group(2))) for m in re.finditer(r"^\s+\d+\s+(\S+)\s+(\d+)", block, re.M)]


def menu(keys):
    return run([], "\n".join(keys) + "\n0\n")


def main():
    if not os.path.exists(MONITOR):
        sys.exit(f"Build the program first: {MONITOR} not found")
    f = lambda name: os.path.join(DATA, name)

    out = run(["run", f("tc01_small_known.csv"), "--k", "3"])
    top = top_counts(out)
    record("TC01", "Exact counts and top-3", "10.0.0.1=8, .2=6, .3=4",
           ", ".join(f"{ip}={c}" for ip, c in top), top == [("10.0.0.1", 8), ("10.0.0.2", 6), ("10.0.0.3", 4)])

    out = run(["run", f("tc02_random_10000.csv"), "--mem", "64"])
    m = re.search(r"undercounts: (\d+)", out)
    record("TC02", "Count-Min never undercounts (64 KB)", "0 undercounts", f"{m.group(1) if m else '?'} undercounts",
           bool(m) and m.group(1) == "0")
    m = re.search(r'wrongly called "seen": (\d+) of (\d+)', out)
    record("TC03", "Bloom filter 'new' answers are correct", "reported, no crash",
           f"{m.group(1)} of {m.group(2)} new connections called seen" if m else "?", bool(m))

    out = run(["run", f("tc04_spike.csv"), "--window", "1000", "--scan", "50", "--flood", "1000000"])
    m = re.search(r"exact\s+precision ([\d.]+)\s+recall ([\d.]+).*?caught (\d+)/(\d+)", out)
    ok = bool(m) and m.group(1) == "1.000" and m.group(2) == "1.000" and m.group(3) == "1"
    record("TC04/TC05", "Spike detection matches labels", "1 alert (10.0.0.99), precision 1, recall 1",
           f"precision {m.group(1)}, recall {m.group(2)}, caught {m.group(3)}/{m.group(4)}" if m else "?", ok)

    out = run(["run", f("tc01_small_known.csv"), "--k", "3", "--out", os.path.join("tests", "tmp_dash.json")])
    ok = "Saved" in out and os.path.exists(os.path.join("tests", "tmp_dash.json"))
    record("TC06", "Results file is written", "JSON results file saved", "saved" if ok else "not saved", ok)
    if ok:
        os.remove(os.path.join("tests", "tmp_dash.json"))

    out = run(["run", f("tc05_empty.csv")])
    record("TC07", "Empty file", "'No records', no crash", out.strip().splitlines()[-1], "No records" in out)
    out = run(["run", f("tc06_header_only.csv")])
    record("TC08", "Header only", "'No records', no crash", out.strip().splitlines()[-1], "No records" in out)

    out = run(["run", f("tc07_one_record.csv")])
    top = top_counts(out)
    record("TC09", "One record", "1 device with count 1", f"{len(top)} device(s): {top}", top == [("10.0.0.7", 1)])

    out = run(["run", f("tc08_five_devices.csv"), "--k", "100"])
    top = top_counts(out)
    record("TC10", "k larger than devices", "all 5 devices, 5..1", ", ".join(str(c) for _, c in top),
           [c for _, c in top] == [5, 4, 3, 2, 1])
    out = run(["run", f("tc08_five_devices.csv"), "--k", "1"])
    top = top_counts(out)
    record("TC11", "k = 1", "10.0.0.25 = 5", f"{top}", top == [("10.0.0.25", 5)])

    out = run(["run", f("tc02_random_10000.csv"), "--mem", "8"])
    m = re.search(r"undercounts: (\d+)", out)
    record("TC12", "Tiny memory (8 KB)", "runs, error higher, 0 undercounts", f"runs, {m.group(1) if m else '?'} undercounts",
           bool(m) and m.group(1) == "0" and "Records: 10000" in out)

    out = run(["run", f("tc01_small_known.csv"), "--window", "1000", "--scan", "0", "--flood", "1000000"])
    ok = "Records: 20" in out and "Detection" in out
    record("TC13", "Threshold 0", "runs; every device with a new connection alerts (checked in unit tests)",
           "runs" if ok else "error", ok)

    out = menu(["1", "nofile.csv"])
    record("TC14", "Missing file (menu)", "'File not found', back to menu", "File not found" if "File not found" in out else "?",
           "File not found" in out)
    out = run(["run", f("tc11_broken_lines.csv")])
    m = re.search(r"Skipped bad lines: (\d+)", out)
    record("TC15", "Broken lines", "5 valid, 7 skipped", f"{m.group(1) if m else '?'} skipped", bool(m) and m.group(1) == "7")
    out = menu(["abc"])
    record("TC16", "Letters at the menu", "'Invalid choice', menu again", "Invalid choice" if "Invalid choice" in out else "?",
           "Invalid choice" in out)
    out = menu(["42", "-1"])
    record("TC17", "Out-of-range menu number", "'Invalid choice' twice", f"{out.count('Invalid choice')} x Invalid choice",
           out.count("Invalid choice") == 2)
    out = menu(["4", "-5"])
    record("TC18", "Negative k", "rejected, k kept at 10", "Keeping 10" if "Keeping 10" in out else "?", "Keeping 10" in out)
    out = menu(["3", "0"])
    record("TC19", "Zero memory", "rejected, memory kept at 256", "Keeping 256" if "Keeping 256" in out else "?",
           "Keeping 256" in out)
    out = menu(["9"])
    record("TC20", "Run before opening a file", "'Open a file first'", "Open a file first" if "Open a file first" in out else "?",
           "Open a file first" in out)
    out = menu(["8", "sideways"])
    record("TC21", "Invalid Bloom reset choice", "rejected, keeps rotate", "Keeping rotate" if "Keeping rotate" in out else "?",
           "Keeping rotate" in out)

    # Decision tree pipeline end to end on tiny data
    feats = os.path.join("tests", "tmp_features.csv")
    model = os.path.join("tests", "tmp_tree.txt")
    run(["features", f("tc04_spike.csv"), "--window", "50", "--out", feats])
    tr = run(["train", feats, "--side", "approx", "--out", model])
    te = run(["test", feats, "--model", model]) if os.path.exists(model) else ""
    ok = "Rules:" in tr and "infected hosts caught" in te
    record("TC22", "Features, train, test pipeline", "tree trained and scored", "ok" if ok else (tr + te)[-80:], ok)
    for p in (feats, model):
        if os.path.exists(p):
            os.remove(p)

    out = run(["train", f("nofile.csv"), "--side", "approx"])
    record("TC23", "Train on a missing file", "'File not found', no crash", "File not found" if "File not found" in out else "?",
           "File not found" in out)

    unit_summary = "not built"
    if os.path.exists(UNIT):
        p = subprocess.run([UNIT], capture_output=True, text=True, timeout=300)
        m = re.search(r"(\d+) passed, (\d+) failed", p.stdout)
        unit_summary = m.group(0) if m else "could not read"

    os.makedirs("results", exist_ok=True)
    with open(os.path.join("results", "test_results.md"), "w") as out_file:
        out_file.write("# Test results\n\n")
        out_file.write(f"C++ unit tests (tests/test_engine.cpp): **{unit_summary}**\n\n")
        out_file.write("| Test | Algorithm or feature | Expected result | Actual result | Pass/Fail |\n|---|---|---|---|---|\n")
        for r in rows:
            out_file.write("| " + " | ".join(str(x).replace("|", "/") for x in r) + " |\n")
    passed = sum(1 for r in rows if r[4] == "Pass")
    print(f"\nEnd-to-end: {passed}/{len(rows)} passed.   Unit tests: {unit_summary}")
    print("Saved results/test_results.md")
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
