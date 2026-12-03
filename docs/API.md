# REST API and live stream

Start the server from the repository root: `monitor-server [--host 127.0.0.1] [--port 8080] [--root .] [--no-open]`.
It opens the analyst console in the browser unless `--no-open` is given or `PORT` is set (hosting).
It serves `web/` at `/` and the API at `/api/...`. It listens on this computer only unless `--host 0.0.0.0` is given.
Every response is JSON; errors are `{"error": "..."}` with status 400 (bad input), 404 (not found),
405 (wrong method) or 409 (a session is already running).

Datasets are referred to by their path under `data/` as listed by `/api/datasets`; no other file can be opened.

## Session parameters (start and run)
| Name | Default | Meaning |
|---|---|---|
| `dataset` | required | e.g. `ctu13/scenario11.csv` |
| `source` | `replay` | `replay` (recorded file) or `follow` (a growing log) |
| `format` | `auto` | `auto`, `csv`, `zeek`, `tshark`, `nfdump` |
| `speed` | `10` | replay speed: 1 = real time, 0 = as fast as possible |
| `mem` | `256` | sketch memory in KB (8 to 65536) |
| `window` | `60` | window length in seconds (0.01 to 3600) |
| `bloom` | `rotate` | `never`, `reset` or `rotate` |
| `trees` | `1` | use `models/tree_exact.txt` and `models/tree_approx.txt` (else thresholds `scan`, `flood`) |
| `localNet` | none | only alert inside these networks, e.g. `147.32.0.0/16` |
| `minFlows` | `1` | a device needs at least this many flows in a window |
| `reorder` | `0` | reorder buffer size for out-of-order timestamps |

## Routes
| Method and path | What it does |
|---|---|
| `GET /api/health` | Server is up; whether a session is running |
| `GET /api/datasets` | Datasets under `data/`: id, kind (ctu13, caida, other), size, labeled, format (csv, zeek, nfdump, unknown), usable |
| `GET /api/models` | Trained trees under `models/` |
| `POST /api/session/start` | Start a live session (parameters above) |
| `POST /api/session/stop` | Stop it |
| `GET /api/status` | Live health: records, records per second, windows, memory exact vs sketch, Bloom fill, hosts caught, settings, and `algorithms`: the structures in use with their live parameters (hash table devices, buckets and load; Count-Min rows and width; Bloom bits, hashes, mode and fill; tree nodes and depth, or the thresholds) |
| `GET /api/stream?since=ID` | Server-sent events: `status`, `start`, `window` (every window: counts, alerts, top talkers, memory), `end` |
| `GET /api/alerts?limit=200&status=new` | Alert log, newest first (status: new, acknowledged, false-alarm). Each alert carries its evidence from the side that raised it: `flows`, `newConnections`, `ports`, `bytes` in that window |
| `POST /api/alerts/status?id=7&status=acknowledged` | Analyst action on one alert |
| `GET /api/allow`, `POST /api/allow?ip=A&allowed=1` | Allow-list: never alert on these devices (applies immediately) |
| `GET /api/device?ip=A` | Exact and sketch counts (total and this window), local or allowed, alert history |
| `GET /api/run?dataset=...` | One complete offline run, returned as the dashboard JSON |
| `GET /api/experiments` | Result CSV files in `results/` (bench, mlsweep) |

## Examples
```bash
curl -X POST "http://localhost:8080/api/session/start?dataset=ctu13/scenario11.csv&speed=20&window=10&localNet=147.32.0.0/16&minFlows=3"
curl -N http://localhost:8080/api/stream
curl "http://localhost:8080/api/device?ip=147.32.84.165"
curl -X POST "http://localhost:8080/api/allow?ip=147.32.84.229"
```
