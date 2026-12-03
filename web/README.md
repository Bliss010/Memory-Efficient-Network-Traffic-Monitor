# web/

Browser front end. It only displays results produced by the C++ engine; it runs no detection itself.

| Page | What |
|---|---|
| `console.html` | **Analyst console** (needs `monitor-server`): session controls with presets, live health (records per second, exact vs sketch memory, Bloom fill with a warning), live chart, alert feed with acknowledge / false alarm / allow actions and filters, top talkers (sketch vs exact), device lookup, allow-list |
| `index.html` | Project page: results charts, memory explorer, run replay, interactive Count-Min Sketch and Bloom filter demos (works without the server) |

Open the console at `http://localhost:8080/console.html` after starting `monitor-server`. Plain HTML, CSS and
JavaScript, no build step; Chart.js and fonts load from CDNs.
