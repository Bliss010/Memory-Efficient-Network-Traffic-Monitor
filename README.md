# Streaming Network Traffic Monitor: engine

## Build (from the repository root)
    g++ -std=c++17 -O2 -Wall -o monitor src/main.cpp src/engine.cpp src/export.cpp src/record.cpp src/exact_table.cpp src/min_heap.cpp src/bloom_filter.cpp src/count_min_sketch.cpp src/approx_topk.cpp src/hash.cpp src/decision_tree.cpp

## Run
    monitor                                   menu-driven program
    monitor run data/ctu13/scenario11.csv     one run + results/dashboard_scenario11.json
    monitor sweep data/ctu13/scenario11.csv   pick thresholds (exact side)
    monitor bench data/ctu13/scenario11.csv data/ctu13/scenario10.csv data/ctu13/scenario9.csv
                                              memory sweep, 5 timed runs -> results/benchmark_ctu13.csv/.json

    monitor features data/ctu13/scenario11.csv --window 10 --out results/features_s11.csv
                                              one row per device per window: exact and sketch features
    monitor train results/features_s10.csv --side approx --out results/tree_approx.txt --depth 6
                                              C++ decision tree (CART), prints its rules
    monitor test results/features_s9.csv --model results/tree_approx.txt
                                              precision, recall, F1, FPR, FNR, hosts caught

Options: --mem KB  --scan N  --flood N  --window SEC  --bloom never|reset|rotate  --k N  --runs N

## Files and owners
| File | Part | Owner |
|---|---|---|
| record.cpp | CSV parsing and validation (parseLine) | Paulina |
| bloom_filter.cpp | Bloom filter (bloomInsert, bloomContains) | Paulina |
| exact_table.cpp | Exact hash table with chaining (hashUpdate, hashCount, hashAddPair, hashHasPair) | Tapuwa |
| min_heap.cpp | Exact top-k with a bounded min-heap (heapTopK) | Tapuwa |
| hash.cpp, count_min_sketch.cpp, approx_topk.cpp | Seeded hash, Count-Min Sketch, approximate top-k | Bliss |
| engine.cpp | Streaming engine, windows, detectSpike, matchLabels | Team |
| decision_tree.cpp | Decision tree (CART) trained on exact or sketch features | Team |
| export.cpp, main.cpp | Output, menu, benchmark | Team |

If a teammate already has their own version of a file, they can replace it, keeping the same function names.

## Detection rules (per device, per time window)
- Scan: more than --scan new connections (new source -> destination pairs)
- Flood: more than --flood flows
An alert is correct if the device sent labeled attack flows in that window.
