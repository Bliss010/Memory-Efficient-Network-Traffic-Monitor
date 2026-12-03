# Contributing

1. **Branch from `main`:** `git checkout -b yourname/short-topic`.
2. **Keep the layers apart:** algorithms in `core/` (no printing, no file paths), input and output in `cli/` and `server/`, display only in `web/`.
3. **Test what you change:** add a case to `tests/test_engine.cpp` (or `tests/test_server.cpp`) with a known answer, then run
   `run_tests`, `run_server_tests` and `python tests/run_tests.py`. All three must pass.
4. **Real data only for results:** CTU-13 and CAIDA. Never commit CAIDA files.
5. **Small commits** with a message that says what changed, then open a pull request to `main` and ask a teammate to review it.

Build: `cmake -S . -B build && cmake --build build`, `make`, or `.\build.ps1` on Windows.
