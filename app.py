"""
Hugging Face Space entry point for Sketch-Radar.
Spaces start this file. It compiles the C++ server (once per start) and then replaces itself with the server,
listening on port 7860, so visitors get the real C++ analyst console and home page.
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
BINARY = os.path.join(ROOT, "monitor-server")

if not os.path.exists(BINARY):
    print("Compiling the Sketch-Radar C++ server ...", flush=True)
    subprocess.run(["make", "monitor-server"], cwd=ROOT, check=True)
    print("Running the unit and server tests ...", flush=True)
    subprocess.run(["make", "run_tests", "run_server_tests"], cwd=ROOT, check=True)
    subprocess.run([os.path.join(ROOT, "run_tests")], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    subprocess.run([os.path.join(ROOT, "run_server_tests")], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    print("All tests passed.", flush=True)

os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)
sys.stdout.flush()
# Replace this Python process with the C++ server on the port Spaces expose.
os.execv(BINARY, [BINARY, "--host", "0.0.0.0", "--port", "7860", "--root", ROOT, "--no-open"])
