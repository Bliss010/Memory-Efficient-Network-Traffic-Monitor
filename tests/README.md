# tests/

- `test_engine.cpp`: 67 C++ unit tests (normal, boundary, invalid, empty and large cases) for every structure,
  the parsers and sources, the engine and the decision tree.
- `run_tests.py`: 22 end-to-end tests that run the real `monitor` program and its menu; writes `results/test_results.md`.
- `test_data/`: the small CSV files the tests use, with expected answers in `TEST_CASES.md`.
