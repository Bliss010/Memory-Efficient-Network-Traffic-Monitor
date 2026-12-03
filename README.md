# Sketch-Radar

**Network attack detection in kilobytes.** Sketch-Radar is a memory-efficient network traffic monitor: it watches traffic like a radar, using fixed-memory sketches (Count-Min Sketch and Bloom filters) instead of tables that grow without limit, and checks every answer against exact counting.


**When are sketches good enough?** A C++ network monitor that detects infected devices twice, once with exact hash tables and once with fixed-memory sketches (Count-Min Sketch and Bloom filters), and measures how small the sketches can get before real attacks are missed.

Team: Bliss Machado, Paulina Skurzak, Tapuwa Kabaira.

**Intended users:** network administrators and security analysts who must watch traffic on devices with little memory (routers, taps, small appliances), and want to know when a cheap, fixed-memory monitor is as trustworthy as an exact one.

## Research question
On real traffic, how small can fixed-memory sketches be before a detector built on them misses infected hosts that exact counting catches, and how does the way a Bloom filter forgets old connections change the answer?

## Main results so far (CTU-13 and CAIDA 2026)
| Finding | Evidence |
|---|---|
| From 64 KB, sketch features detect as well as exact counting | F1 0.825 vs 0.800, 3/3 infected hosts, exact needed 5.8 MB (CTU-13 scenario 11) |
| At 16 KB a real infected host is missed | F1 0.632, 2/3 hosts |
| The Bloom filter's reset strategy matters as much as its size | On a botnet never seen in training: never reset 0.703 (exact 0.704), rotate 0.107, reset each window 0.073 at 4 MB |
| At Internet scale the sketches are also faster | 10M CAIDA 2026 packets: exact 1,107 ns/record, sketches 652 ns/record |
| A learned detector beats fixed thresholds | Decision tree F1 0.80+ vs 0.19 for the best fixed thresholds |

## Methods
| Side | Structures (all written by us) | Cost per record | Memory |
|---|---|---|---|
| Exact | Hash table with separate chaining, bounded min-heap (top-k) | expected O(1) | grows, Θ(devices + connections) |
| Approximate | Count-Min Sketch (d × w), Bloom filters, k-candidate list | Θ(d) and Θ(k) | fixed |
| Detection | Decision tree (CART, weighted Gini) on per-window features from either side | O(depth) per device | small |

Features per device per 10-second window: flows, new connections, bytes, distinct destination ports, and three ratios.

## Build
Requirements: a C++17 compiler (GCC 9+ or Clang 10+). Nothing else to install: there is no third-party code, including the web server.

```bash
cmake -S . -B build && cmake --build build      # CMake
make                                            # or make (Linux/macOS), mingw32-make on Windows
.\build.ps1                                     # or PowerShell on Windows, g++ only
```

## Run
### One run on a recorded file
```bash
./monitor run data/ctu13/scenario11.csv --window 10 --model-exact models/tree_exact.txt --model-approx models/tree_approx.txt
```

### Live monitoring (three traffic sources)
| Source | Command |
|---|---|
| Replay a recording as if live (10× real time) | `./monitor stream data/ctu13/scenario11.csv --speed 10 --window 10` |
| Follow a growing Zeek log | `./monitor stream /opt/zeek/logs/current/conn.log --source follow --format zeek` |
| Follow NetFlow from nfdump | `nfdump -R /var/cache/nfdump -o csv > flows.csv` then `./monitor stream flows.csv --source follow` |
| Capture an interface with tshark | `tshark -i eth0 -l -T fields -E separator=, -e frame.time_epoch -e ip.src -e ip.dst -e tcp.dstport -e udp.dstport -e ip.proto -e frame.len \| ./monitor stream --source stdin --format tshark` |

Live formats carry no attack labels; their records are processed but not scored. Only capture traffic on networks you own or are allowed to monitor.

### Web server (REST API and live stream)
```bash
./monitor-server            # then open http://localhost:8080/console.html
```
The **analyst console** (`web/console.html`) connects to the server: pick a dataset and settings (or a preset),
start a live session, and watch alerts, top talkers, memory and Bloom filter health update every window.
Acknowledge alerts, mark false alarms, allow-list known servers, and look up any device.

The server is our own HTTP code in C++ (no third-party library). It runs live sessions on any dataset in `data/`,
streams every window to the browser, keeps an alert log with analyst actions (acknowledge, false alarm, allow-list),
and answers device lookups from both the exact tables and the sketches. Every route is in `docs/API.md`.

### Experiments
```bash
./monitor bench FILE1 FILE2 FILE3                 # speed, memory, sketch and Bloom error, 16 KB to 1 MB, 5 runs
./monitor mlsweep TEST.csv TRAIN.csv --window 10  # detection F1 vs sketch memory, 16 KB to 4 MB
./monitor features FILE --out F.csv ; ./monitor train F.csv --side approx ; ./monitor test F2.csv --model results/tree_approx.txt
```
Run `./monitor` with no arguments for the menu.

## Data
| Dataset | Use | How to get it |
|---|---|---|
| CTU-13 scenarios 9, 10, 11 | Labeled real botnet traffic; main detection results | `data/README.md` |
| CAIDA 100G 2026 (2026-01-15 13:00 UTC) | Real backbone traffic; speed, memory, sketch error | `data/README.md` |
| Real CTU-13 sample in `data/sample/` | A 10-minute real slice of scenario 11 for quick demos | `scripts/make_samples.py` |

All results and demos use real traffic only. CAIDA data is never committed (CAIDA Acceptable Use Agreement).
`tests/test_data/` holds small hand-written test cases with known answers, used only to check correctness.

## Tests
```bash
./run_tests              # 79 C++ unit tests of the engine, parsers and sources (assert-style, no framework)
./run_server_tests       # 32 server tests: JSON, URLs, settings, every route without a socket, a full live session
python tests/run_tests.py   # 22 end-to-end tests of the real program and menu; writes results/test_results.md
```

## Repository layout
| Folder | Contents |
|---|---|
| `core/` | All algorithms and data structures, traffic sources and parsers (C++) |
| `cli/` | The `monitor` program: menu and commands |
| `server/` | C++ REST and live-stream server: HTTP over sockets (Windows and Linux), API routes, monitor service |
| `web/` | Browser front end: displays results only, no algorithms |
| `tests/` | Unit tests, end-to-end tests, test data |
| `scripts/` | Python data converters and figure scripts (data preparation only) |
| `data/` | Dataset instructions and small samples (large datasets are not committed) |
| `docs/` | Architecture, roadmap, figures |

## References
- Xia, J. et al. SketchSAGE: Enabling efficient IoT network intrusion detection based on graph neural networks. J. King Saud Univ. Comput. Inf. Sci. 38, 611 (2026).
- Cormode, G., Muthukrishnan, S. An improved data stream summary: the count-min sketch and its applications. J. Algorithms 55(1), 2005.
- Garcia, S. et al. An empirical comparison of botnet detection methods. Computers & Security 45, 2014 (CTU-13).
- The CAIDA Anonymized Two-Way Traffic Packet Header Traces (2026), doi:10.21986/CAIDA.DATA.ANONYMIZED-2-WAY-TRAFFIC-HEADER-TRACE.
