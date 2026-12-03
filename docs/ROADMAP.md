# Roadmap

| Phase | What | Status |
|---|---|---|
| 1 | Restructure (core, cli, tests, scripts, web, docs), CMake + make, live traffic sources (replay, follow, stdin) with csv, Zeek, tshark and nfdump formats, live window hook, console live monitor | Done |
| 2 | C++ HTTP server written by us: REST API (`/api/health`, `/api/datasets`, `/api/run`, `/api/device`, `/api/alerts`, `/api/settings`, `/api/experiments`) and a live stream (`/api/stream`, server-sent events) | Next |
| 3 | Analyst console in `web/`: live alert feed, top talkers, device lookup, alert actions (acknowledge, false alarm, allow-list), what-if panel (memory, window, Bloom reset), health panel, experiments page | Planned |
| 4 | Random forest in C++ (bagging over our CART), feature importance, alert-threshold tuning | Planned |
| 5 | Dockerfile that builds and runs the tests, free hosting (Render) | Planned |
| 6 | Paper-ready experiments: memory × reset × window sweeps, repeated runs with confidence intervals, TII-SSRC-23 and CAIDA DDoS 2007 mixed into CAIDA 2026 | Planned |
