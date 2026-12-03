# server/

`monitor-server`: our own HTTP/1.1 server in C++ (Winsock on Windows, POSIX sockets elsewhere), one thread per
connection, static files from `web/`, and server-sent events for the live stream.

| File | What |
|---|---|
| http_server | Sockets, request parsing, routing, static files (path traversal rejected), server-sent events |
| json | Small JSON writer with escaping |
| monitor_service | Live session in a background thread, event log, alert log and actions, allow-list, device lookup, offline runs |
| api | Every route in `docs/API.md` |
| main | Command line: `--host`, `--port` (or `PORT`), `--root` |

Locking: the worker thread holds the engine lock per record; requests that read the engine take the same lock,
always before the data lock, so the two locks are never taken in opposite orders.
