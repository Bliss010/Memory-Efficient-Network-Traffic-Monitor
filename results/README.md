# Results

- `benchmark_results.csv`: exact vs. Count-Min Sketch on the three synthetic files (5 runs each).
- `benchmark_output.txt`: the same results as printed by `./benchmark`.

Reproduce from the repository root:

```
python tools/make_synthetic.py
g++ -std=c++17 -O2 -Isrc -o benchmark tools/benchmark.cpp src/hash.cpp src/count_min_sketch.cpp src/approx_topk.cpp
./benchmark
```
