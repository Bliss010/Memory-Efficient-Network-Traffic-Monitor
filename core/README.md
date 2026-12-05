# core/

All algorithms, data structures and traffic sources, in C++17 with no third-party code.

| File | What | Owner |
|---|---|---|
| record | CSV record and `parseLine()` validation | Paulina |
| traffic_source | Replay, follow and stdin sources; csv, Zeek, tshark and nfdump parsers | Team |
| exact_table | Hash table with separate chaining (counts, seen connections) | Tapuwa |
| min_heap | Exact top-k with a bounded min-heap | Tapuwa |
| hash | Seeded FNV-1a hash | Bliss |
| count_min_sketch | Count-Min Sketch (standard and conservative update) | Bliss |
| approx_topk | Candidate list for approximate top-k | Bliss |
| bloom_filter | Bloom filter with double hashing | Paulina |
| stable_bloom | Stable Bloom filter (Deng and Rafiei 2006): 2-bit cells, P random decrements per insert | Team |
| decision_tree | CART decision tree, weighted Gini, save/load, printable rules | Team |
| engine | Streaming engine: windows, features, alerts, scoring, live hook | Team |
| export | Summaries, CSV and dashboard JSON | Team |
