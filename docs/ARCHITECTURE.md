# Architecture

```
 traffic sources                 core/ (C++)                          outputs
 ───────────────                 ───────────                          ───────
 replay  (file, paced)  ─┐   LineParser (csv, zeek, tshark, nfdump)
 follow  (growing log)  ─┼─► TrafficSource::next(Record) ─► Engine ─► window hook ─► cli: console / JSON
 stdin   (tshark pipe)  ─┘                                   │                       server: REST + live stream
                                                             │                       web: analyst console
                                 exact side                  │   approximate side
                                 ExactTable (chaining)       │   CountMinSketch (d × w)
                                 heapTopK (min-heap)         │   BloomFilter (rotate / reset / never)
                                                             ▼   ApproxTopK (k candidates)
                                         per-window features (flows, new, bytes, ports)
                                                             ▼
                                         DecisionTree (CART)  ─►  alerts, scored against labels
```

## Data flow for one record
1. A source reads one line; `LineParser` turns it into a `Record` or reports it as bad.
2. `engineProcess` updates both sides: exact tables and sketches see the same record.
3. When the record's time passes the end of the window, `closeWindow` builds features per device,
   asks the tree (or thresholds) for alerts on each side, scores them against labels when present,
   calls the `onWindow` hook, and resets the per-window structures.

## Design rules
- Algorithms live in `core/` and do no printing; `cli/` and `server/` handle input and output.
- Every structure is our own code. Python is only used before (data conversion) and after (figures).
- Live mode (`keepHistory = false`) keeps memory bounded: window results are handed to the hook and then dropped.
