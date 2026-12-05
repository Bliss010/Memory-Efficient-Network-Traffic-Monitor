<img src="web/logo.svg" width="72" alt="Sketch-Radar logo">

# Sketch-Radar

**When are sketches good enough?** A C++ network traffic monitor that detects infected devices twice, once with exact hash tables and once with fixed-memory sketches (Count-Min Sketch and Bloom filters), and measures how small the sketches can get before real attacks are missed. It comes with a live analyst console served by our own C++ web server.

Course project for EECE 7205 Fundamentals of Computer Engineering, Northeastern University. Team: Bliss Machado, Paulina Skurzak, Tapuwa Kabaira.

**Intended users:** network administrators and security analysts who must watch traffic on devices with little memory (routers, network taps, small appliances), and who want to know when a cheap, fixed-memory monitor is as trustworthy as an exact one.

## Research question
On real traffic, how small can fixed-memory sketches be before a detector built on them misses infected hosts that exact counting catches, and how does the way a Bloom filter forgets old connections change the answer?

## Methods
| Side | Structures (all written by us) | Cost per record | Memory |
|---|---|---|---|
| Exact (answer key) | Hash table with separate chaining, bounded min-heap for top-k | expected O(1) | grows: Θ(devices + connections) |
| Approximate | Count-Min Sketch (d × w, standard or conservative update), Bloom filters with double hashing (never, reset, rotate or sliding-window forgetting), Stable Bloom filter, k-candidate list | Θ(d), Θ(h); Stable Bloom Θ(h + P) | fixed |
| Detection | Decision tree (CART, weighted Gini) on 7 per-window features from either side; fixed thresholds as the baseline | O(depth) per device | small |
| Streaming | Parsers for our CSV, Zeek conn.log, tshark and nfdump; min-heap reorder buffer for out-of-order timestamps | Θ(log k) with reordering | Θ(k) |

Features per device per 10-second window: flows, new connections, bytes, distinct destination ports, and three ratios.

## Main results
All results are from real traffic: CTU-13 (13 labeled botnet captures from a real campus network) and CAIDA 2026 (100G backbone).

### Across all 13 CTU-13 scenarios (leave-one-scenario-out)
Each scenario is tested on a decision tree trained only on the other 12. Three hash seeds per setting; seeds are averaged within each scenario, and intervals are 95% over the 13 scenarios. Infected hosts are counted inside the campus network (`--truth-net 147.32.0.0/16`). Exact counting: mean F1 **0.694 ± 0.131**.

**F1 minus exact F1** (mean ± 95% CI over scenarios):

| Bloom filter reset | 16 KB | 64 KB | 256 KB | 1 MB | 4 MB |
|---|---|---|---|---|---|
| Never | −0.202 ± 0.095 | −0.089 ± 0.051 | +0.014 ± 0.085 | **−0.001 ± 0.008** | **−0.000 ± 0.004** |
| Reset every window | **−0.147 ± 0.064** | −0.040 ± 0.060 | −0.027 ± 0.070 | −0.016 ± 0.064 | −0.014 ± 0.063 |
| Rotate (two filters) | −0.235 ± 0.074 | −0.083 ± 0.068 | −0.052 ± 0.056 | −0.004 ± 0.104 | −0.007 ± 0.110 |

Scenarios within 0.02 F1 of exact at 1 MB: never 11/13, reset 9/13, rotate 7/13.

- **1 MB of sketches reproduces exact detection on all 13 captures** when the Bloom filter never resets: at most 0.05 F1 from exact on every scenario (13/13 within 0.02 at 4 MB).
- **To replace exact counting, a sketch must forget the same way.** Rotating or resetting filters match exact only on average; on single botnets they still differ by up to 0.46 F1 at 4 MB, because forgetting changes what "new connection" means. More memory does not remove that difference.
- **With very little memory, reset every window:** at 16 KB, resetting beats rotating on 12 of 13 scenarios (Wilcoxon signed-rank p = 0.002) and beats never resetting on 12 of 13 (p = 0.017).
- **Small memory costs detection:** at 16 KB every mode loses 0.15–0.24 F1 against exact (p ≤ 0.003).
- **Some botnets are hard for every method:** Sogou (scenario 7, exact F1 0.24) and Virut (scenario 13, 0.38).

Figures: `results/figures/fig_loso_difference.png`, `fig_loso_heatmap.png`, `fig_loso_exact_by_scenario.png`; statistics in `results/loso_summary.csv`. Reproduce with `monitor loso` (see Run) and `python scripts/analyze_loso.py results/loso_full.csv`.

### Modern traffic and the control experiment
- **CTU-SME-11 (real network, February 2023), trained on all 13 CTU-13 scenarios:** never-reset sketches at 256 KB or more match exact counting (F1 0.281 vs 0.280) on four Windows machines. The 2011-trained detector itself transfers weakly to 2023 malware (exact F1 0.28 vs 0.69 within CTU-13); naively mixing the two networks in training lowered both.
- **Control: exact counting that forgets the same way.** Exact counting cleared every window matches reset-every-window sketches (CTU-13: 0.679 vs 0.679; CTU-SME-11: 0.297 vs 0.298), and exact counting with two rotating tables matches rotating sketches (0.249 vs 0.250). The differences between Bloom modes come from how "new connection" is defined, not from sketch errors.

### System measurements
- **At backbone scale the sketches are faster:** on 10 million CAIDA 2026 packets, exact counting takes about 1,107 ns per record and the sketches about 652 ns, because the exact tables outgrow the CPU cache.
- **Backbone traffic needs megabytes:** on CAIDA 10M, the Bloom filter wrongly calls 78% of new connections "seen" at 256 KB and 27% at 1 MB.
- **A learned detector beats fixed thresholds:** the best of 25 threshold settings reached F1 0.19 on scenario 11; the decision tree reaches 0.80.

### Case study: one train/test pair
Trained on scenario 10, tested on scenario 11 (the same Rbot family); exact counting needed 5.8 MB:

| Sketch memory | 16 KB | 64 KB | 256 KB | 1 MB | 4 MB | Exact |
|---|---|---|---|---|---|---|
| F1 | 0.632 | 0.825 | 0.825 | 0.839 | 0.839 | 0.800 |
| Infected hosts caught | 2/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |

For this one pair 64 KB was enough; across all 13 scenarios about 1 MB is needed.

## Build
Requirements: a C++17 compiler (GCC 9+ or Clang 10+). There is no third-party code, including the web server.

```bash
cmake -S . -B build && cmake --build build      # CMake 3.16+
make                                            # or make (Linux/macOS), mingw32-make on Windows
.\build.ps1                                     # or PowerShell on Windows, g++ only
```
This builds `monitor` (command line), `monitor-server` (web server), `run_tests` and `run_server_tests`.

## Run
### Web app: live analyst console
```bash
./monitor-server            # Windows: .\monitor-server.exe
```
The browser opens `http://localhost:8080/console.html` (the main page is at `/`). The server lists every dataset in `data/`, and listens on this computer only.

In the console: pick a scenario preset (for example *Rbot DDoS · scenario 11*), press **Start**, and watch each window arrive live: alerts with their evidence, top talkers (sketch estimate next to exact count), exact memory growing while sketch memory stays fixed, Bloom filter fill with a warning, and the algorithms in use with their live parameters. Acknowledge alerts, mark false alarms, allow-list known servers, and look up any device. Every route is documented in [`docs/API.md`](docs/API.md).

### Command line
| Command | What it does |
|---|---|
| `monitor` | Menu-driven program |
| `monitor run FILE --window 10 --model-exact models/tree_exact.txt --model-approx models/tree_approx.txt` | One run; prints detection, memory and sketch error; writes `results/dashboard_NAME.json` |
| `monitor stream FILE --speed 20 --window 10` | Live console monitor: prints alerts window by window |
| `monitor bench FILE...` | Speed, memory, Count-Min and Bloom filter error from 16 KB to 1 MB, 5 timed runs |
| `monitor mlsweep TEST TRAIN --window 10` | Detection F1 against sketch memory, 16 KB to 4 MB |
| `monitor loso S1.csv ... S13.csv --truth-net 147.32.0.0/16 --seeds 3 --resume` | Leave-one-scenario-out: train on the other scenarios, test on each; every memory size and Bloom mode, mean F1 with 95% confidence intervals; `--resume` continues a stopped run |
| `monitor crosstest TRAIN... --test T1.csv,T2.csv --truth-net NET --test-truth-net NET2` | Cross-dataset test: train on one set of captures (for example CTU-13, 2011), test on another (CTU-SME-11, 2023); same output and `--resume` as `loso` |
| `monitor features FILE` · `monitor train F.csv --side approx` · `monitor test F2.csv --model T.txt` | Build features, train a tree (prints its rules), test it |

Common options: `--mem KB`, `--window SEC`, `--bloom never|reset|rotate`, `--k N`, `--scan N`, `--flood N`.
R3 baselines: `--bloom sliding` (with `--slices S`: S per-window filters; rotate is S = 2), `--bloom stable` (Stable Bloom filter, Deng and Rafiei 2006), `--exact-forget never|window|rotate` (exact side that forgets like the Bloom modes), `--cms conservative` (conservative-update Count-Min).
Experiment controls: `--seed N` (hash seed; 0 reproduces the original runs), `--offset S` (shift window boundaries), `--truth-net NET` (count infected hosts only inside the labeled network).
Analyst options: `--local-net 147.32.0.0/16`, `--min-flows 3`, `--allow IP,IP` (or `@file`), `--reorder N`.

### Live traffic sources
| Source | Command |
|---|---|
| Replay a recording as if live | `monitor stream data/ctu13/scenario11.csv --speed 10` |
| Follow a growing Zeek log | `monitor stream conn.log --source follow --format zeek` |
| Follow NetFlow (nfdump CSV) | `monitor stream flows.csv --source follow --format nfdump` |
| Capture an interface with tshark | `tshark -i eth0 -l -T fields -E separator=, -e frame.time_epoch -e ip.src -e ip.dst -e tcp.dstport -e udp.dstport -e ip.proto -e frame.len \| monitor stream --source stdin --format tshark` |

Live formats carry no attack labels; their alerts are unverified. Only capture traffic on networks you own or are allowed to monitor.

## Deploy (free, Docker)
The `Dockerfile` builds the server, runs the unit and server tests (a failing test stops the build), and packs the
server with the web pages, the trained trees and the real 10-minute CTU-13 sample. CAIDA data is never included.
```bash
docker build -t sketch-radar .
docker run -p 8080:8080 sketch-radar        # then open http://localhost:8080/console.html
```
On Render (free tier): New → Web Service → connect this repository → it detects the Dockerfile → Instance type Free → Create.
Render sets `PORT`, which the server reads, and the container listens on 0.0.0.0. A free service sleeps after
15 minutes without visitors, so the first page load after that takes about 30 seconds. The public demo runs the
real CTU-13 sample; sessions are shared by everyone using the page.

## Data
| Dataset | Used for | Records |
|---|---|---|
| CTU-13 scenarios 1–13 (7 botnet families: Neris, Rbot, Virut, Menti, Sogou, Murlo, NSIS.ay; 35 infected host-scenario pairs) | Leave-one-scenario-out detection | 13 captures |
| CTU-13 scenario 11 (Rbot, DDoS, 3 infected hosts) | Case study, live demo | 107,251 flows |
| CTU-13 scenario 10 (Rbot, DDoS, 10 infected hosts) | Case study training | 1,309,791 flows |
| CAIDA 100G backbone, 2026-01-15 13:00 UTC | Speed, memory, sketch error | 1M, 5M, 10M packets |

CTU-13 labels each flow as botnet, verified normal or background; background traffic is processed but not scored. How to download and convert each dataset is in [`data/README.md`](data/README.md). Only a 10-minute CTU-13 sample is committed. **CAIDA data is never committed** (CAIDA Acceptable Use Agreement).

## Tests
```bash
./run_tests                 # 105 unit tests: every structure, the parsers and sources, the engine, the tree
./run_server_tests          # 35 server tests: JSON, URLs, settings, every route without a socket, a full live session
python tests/run_tests.py   # 22 end-to-end tests of the real program and menu; writes results/test_results.md
```
A small assert-style harness, no framework. Test inputs in `tests/test_data/` are hand-written cases with known answers (normal, boundary, invalid, empty, large); they are never used for results.

## Progress
| Feature | Status | Evidence |
|---|---|---|
| CSV parsing and validation | Complete | `parseLine()`: field count, numbers, ports, labels; bad lines skipped and counted |
| Exact hash table and min-heap top-k | Complete | Unit tests incl. forced collisions, growth to 10,000 keys, ties |
| Count-Min Sketch and approximate top-k | Complete | Never undercounts (tested at 1 KB and 64 KB); top-10 matches exact at 1 MB |
| Bloom filter, three reset modes | Complete | No false negatives (tested); reset mode is a main research result |
| Streaming engine and windows | Complete | Exact and sketch side see every record; 64-bit counts |
| Decision tree (CART) | Complete | Trained and tested on different CTU-13 captures; save and load |
| Experiments | Complete | `bench`, `mlsweep`, `sweep`; result CSVs in `results/` |
| Live traffic sources | Complete | Replay, follow, stdin; csv, Zeek, tshark, nfdump; reorder buffer |
| Analyst filters | Complete | Home network, minimum flows, allow-list |
| Web server | Complete | Our own HTTP server (Windows and Linux), REST API, server-sent events |
| Analyst console | Complete | Live alerts with actions, device lookup, algorithms panel; tested in a browser |
| Random forest, deployment | Planned | See [`docs/ROADMAP.md`](docs/ROADMAP.md) |

## Known limitations
- **Labeled results come from one network** (CTU-13, 2011, 13 captures); CAIDA has no labels, so its alerts are unverified. TII-SSRC-23 (2023 testbed) is next.
- **Small test sets for some scenarios:** scenario 11 has 178 verified device-windows and scenario 7 has 189.
- **Hash-seed and scenario intervals differ:** the 95% intervals above are over scenarios; three hash seeds per setting.
- **Results depend on settings:** memory split, window length and Bloom reset mode.
- **Alerts live in memory:** the alert log and allow-list are lost when the server restarts.
- **No logins or HTTPS:** the server is meant for one analyst on one computer.
- **IPv4 only** for the home-network filter.

## Repository layout
| Folder | What goes there | Owner |
|---|---|---|
| `core/` | All algorithms and data structures, traffic sources and parsers (C++, no printing) | per file in `core/README.md` |
| `cli/` | The `monitor` program: menu and commands | Team |
| `server/` | HTTP server, REST API, live sessions | Bliss |
| `web/` | Main page and analyst console (display only, no algorithms) | Bliss |
| `tests/` | Unit, server and end-to-end tests, test cases | Team |
| `scripts/` | Python: data download and converters, dataset summary, leave-one-out analysis and figures | Bliss |
| `models/` | Trained decision trees (CTU-13 scenario 10) | Team |
| `results/` | Experiment results (real data) | Team |
| `data/` | Dataset instructions and a CTU-13 sample (large data is not committed) | Bliss |
| `docs/` | Architecture, API, roadmap, figures | Team |

Every folder has its own README. Earlier iterations are in [Streaming-Network-Traffic-Monitor](https://github.com/Bliss010/Streaming-Network-Traffic-Monitor).

## References
- Cormode, G., Muthukrishnan, S. An improved data stream summary: the count-min sketch and its applications. *J. Algorithms* 55(1), 2005.
- Bloom, B. H. Space/time trade-offs in hash coding with allowable errors. *Commun. ACM* 13(7), 1970.
- Li, Y., Miao, R., Kim, C., Yu, M. FlowRadar: A better NetFlow for data centers. *NSDI* 2016.
- Garcia, S. et al. An empirical comparison of botnet detection methods. *Computers & Security* 45, 2014 (CTU-13).
- Xia, J. et al. SketchSAGE: Enabling efficient IoT network intrusion detection based on graph neural networks. *J. King Saud Univ. Comput. Inf. Sci.* 38, 611 (2026).
- The CAIDA Anonymized Two-Way Traffic Packet Header Traces (2026), doi:10.21986/CAIDA.DATA.ANONYMIZED-2-WAY-TRAFFIC-HEADER-TRACE.

## Contributing
Read [`CONTRIBUTING.md`](CONTRIBUTING.md).
