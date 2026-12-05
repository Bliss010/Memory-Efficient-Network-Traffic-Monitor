"""
Hugging Face Space entry point for Sketch-Radar.
Spaces start this file. It compiles the C++ server and its tests (once per start), runs the tests, then runs the
server on port 7860 as a child process, so visitors get the real C++ analyst console and home page.
If the server stops unexpectedly it is started again; when the Space itself is stopped (SIGTERM), it shuts down.
"""
import os
import signal
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
BINARY = os.path.join(ROOT, "monitor-server")


def log(msg):
    print(msg, flush=True)


if not os.path.exists(BINARY):
    log("Compiling the Sketch-Radar C++ server ...")
    subprocess.run(["make", "monitor-server"], cwd=ROOT, check=True)
    log("Running the unit and server tests ...")
    subprocess.run(["make", "run_tests", "run_server_tests"], cwd=ROOT, check=True)
    subprocess.run([os.path.join(ROOT, "run_tests")], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    subprocess.run([os.path.join(ROOT, "run_server_tests")], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    log("All tests passed.")

os.makedirs(os.path.join(ROOT, "results"), exist_ok=True)

stopping = False
child = None


def on_term(sig, _frame):
    global stopping
    stopping = True
    log(f"Space is stopping (signal {sig}); shutting the server down.")
    if child and child.poll() is None:
        child.terminate()


signal.signal(signal.SIGTERM, on_term)
signal.signal(signal.SIGINT, on_term)

starts = []
while not stopping:
    starts = [t for t in starts if time.time() - t < 60] + [time.time()]
    if len(starts) > 5:
        log("The server stopped 5 times within a minute; waiting 30 s before trying again.")
        time.sleep(30)
        starts = []
    # start_new_session: the server gets its own process group, so signals meant for this
    # launcher are not delivered to the server as well
    child = subprocess.Popen([BINARY, "--host", "0.0.0.0", "--port", "7860", "--root", ROOT, "--no-open"],
                             cwd=ROOT, start_new_session=True)
    code = child.wait()
    if not stopping:
        log(f"The server exited with code {code}; starting it again in 2 s.")
        time.sleep(2)
log("Launcher finished.")
