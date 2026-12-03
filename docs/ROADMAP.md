# Roadmap

| Phase | What | Status |
|---|---|---|
| 1 | Restructure (core, cli, tests, scripts, web, docs), CMake + make, live traffic sources (replay, follow, stdin) with csv, Zeek, tshark and nfdump formats, live window hook, console live monitor | Done |
| 2 | C++ HTTP server written by us (Windows and Linux sockets): REST API, live stream (server-sent events), alert log with analyst actions, allow-list, device lookup, offline runs; 32 tests without a socket | Done |
| 3 | Analyst console (`web/console.html`): session controls and presets, live health, live chart, alert feed with actions and filters, top talkers, device lookup, allow-list; tested in a browser against the real server | Done |
| 4 | Random forest in C++ (bagging over our CART), feature importance, alert-threshold tuning | Next |
| 5 | Dockerfile that builds and runs the tests, free hosting (Render) | Planned |
| 6 | Paper-ready experiments: memory × reset × window sweeps, repeated runs with confidence intervals, TII-SSRC-23 and CAIDA DDoS 2007 mixed into CAIDA 2026 | Planned |
