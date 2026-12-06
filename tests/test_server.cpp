// Server tests without a network: JSON writer, URL helpers, settings checks, and every route
// through HttpServer::dispatch() (no socket), plus a complete live session on a test file.
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>
#include "api.h"
#include "http_server.h"
#include "json.h"
#include "monitor_service.h"

static int passed = 0, failed = 0;
#define CHECK(name, cond) do { if (cond) { passed++; std::cout << "PASS  " << name << "\n"; } \
                               else { failed++; std::cout << "FAIL  " << name << "\n"; } } while (0)

static HttpRequest get(const std::string& path, const std::string& query = "") {
    HttpRequest r; r.method = "GET"; r.path = path; r.query = parseQuery(query); return r;
}
static HttpRequest post(const std::string& path, const std::string& query = "") {
    HttpRequest r = get(path, query); r.method = "POST"; return r;
}
static bool has(const std::string& s, const std::string& part) { return s.find(part) != std::string::npos; }

int main() {
    // ---------- JSON writer ----------
    {
        Json j;
        j.beginObject().key("a").value(1).key("s").value("x\"y\n").key("list").beginArray().value(true).null().endArray()
         .key("t").value(1700001000.25).endObject();
        CHECK("JSON object with escaping, arrays, null", j.str() == "{\"a\":1,\"s\":\"x\\\"y\\n\",\"list\":[true,null],\"t\":1700001000.25}");
        Json n;
        n.value(1.0 / 0.0);
        CHECK("Infinity is written as null", n.str() == "null");
    }
    // ---------- URL helpers ----------
    CHECK("urlDecode handles %20, + and %2F", urlDecode("a%20b+c%2Fd") == "a b c/d");
    {
        auto q = parseQuery("dataset=ctu13%2Fscenario11.csv&mem=64&flag");
        CHECK("parseQuery decodes keys and values", q["dataset"] == "ctu13/scenario11.csv" && q["mem"] == "64" && q.count("flag"));
    }
    CHECK("Static paths: '..', backslashes and drive letters are rejected",
          safeStaticPath("/index.html") && !safeStaticPath("/../secret") && !safeStaticPath("/a\\b") && !safeStaticPath("/C:/x") && !safeStaticPath("x"));
    CHECK("MIME types", mimeType("/a.html").rfind("text/html", 0) == 0 && mimeType("/a.js").rfind("text/javascript", 0) == 0);

    // ---------- settings checks ----------
    {
        SessionConfig c;
        std::string err;
        CHECK("Settings: dataset is required", !configFromParams(parseQuery("mem=64"), c, err));
        CHECK("Settings: memory below 8 KB is rejected", !configFromParams(parseQuery("dataset=x&mem=3"), c, err) && has(err, "mem"));
        CHECK("Settings: unknown Bloom mode is rejected", !configFromParams(parseQuery("dataset=x&bloom=sometimes"), c, err));
        CHECK("Settings: bad local network is rejected", !configFromParams(parseQuery("dataset=x&localNet=999.1.1.1/8"), c, err));
        CHECK("Settings: an IPv6 home network is accepted", configFromParams(parseQuery("dataset=x&localNet=2001:db8::/32,147.32.0.0/16"), c, err) &&
              c.engine.localNets.size() == 2 && c.engine.localNets[0].v6);
        CHECK("Settings: a full valid set is read", configFromParams(parseQuery("dataset=x&mem=64&window=0.5&bloom=never&speed=20&localNet=147.32.0.0/16&minFlows=3&trees=0"), c, err) &&
              c.engine.memoryKB == 64 && c.engine.windowSeconds == 0.5 && c.engine.bloomMode == BLOOM_NEVER && c.speed == 20 &&
              c.engine.localNets.size() == 1 && c.engine.minFlows == 3 && !c.useTrees);
    }

    // ---------- every route through dispatch (no socket) ----------
    // results go to a fresh temporary folder, so the saved alert log never touches the repository
    namespace fs = std::filesystem;
    const std::string results = (fs::temp_directory_path() / ("sketch_radar_test_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))).string();
    MonitorService svc("tests/test_data", "tests/no_models", results);
    HttpServer server("127.0.0.1", 0, "web");
    registerRoutes(server, svc);
    auto call = [&](const HttpRequest& r) { return server.dispatch(r); };

    CHECK("GET /api/health", call(get("/api/health")).status == 200 && has(call(get("/api/health")).body, "\"ok\":true"));
    HttpResponse ds = call(get("/api/datasets"));
    CHECK("GET /api/datasets lists the test files", ds.status == 200 && has(ds.body, "tc04_spike.csv"));
    CHECK("Unknown dataset is refused (no arbitrary files)", call(post("/api/session/start", "dataset=../../secret.csv")).status == 400);
    CHECK("Wrong method gives 405", call(get("/api/session/start")).status == 405);
    CHECK("Unknown API route gives 404", call(get("/api/nope")).status == 404);
    CHECK("Device lookup needs an ip", call(get("/api/device")).status == 400);

    std::string start = "dataset=tc04_spike.csv&speed=0&trees=0&scan=50&flood=1000000&window=1000";
    HttpResponse st = call(post("/api/session/start", start));
    CHECK("POST /api/session/start is accepted", st.status == 200 && has(st.body, "\"dataset\":\"tc04_spike.csv\""));
    for (int i = 0; i < 50 && svc.running(); i++) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    HttpResponse status = call(get("/api/status"));
    CHECK("Session ends and reports 200 records", !svc.running() && has(status.body, "\"records\":200"));
    CHECK("The end summary shows 1 of 1 infected hosts caught", has(status.body, "\"caughtExact\":1") && has(status.body, "\"caughtSketch\":1"));
    HttpResponse al = call(get("/api/alerts", "limit=10"));
    CHECK("GET /api/alerts has the spike alert on both sides", has(al.body, "10.0.0.99") && has(al.body, "\"side\":\"exact\"") && has(al.body, "\"side\":\"sketch\""));
    CHECK("Alert can be marked as a false alarm", call(post("/api/alerts/status", "id=1&status=false-alarm")).status == 200 &&
          has(call(get("/api/alerts", "status=false-alarm")).body, "\"id\":1"));
    CHECK("Unknown alert id gives 404", call(post("/api/alerts/status", "id=12345&status=acknowledged")).status == 404);
    CHECK("Bad alert status gives 400", call(post("/api/alerts/status", "id=1&status=maybe")).status == 400);
    HttpResponse dev = call(get("/api/device", "ip=10.0.0.99"));
    CHECK("Datasets report their format and whether they can be read",
          has(ds.body, "\"format\":\"csv\"") && has(ds.body, "\"usable\":true"));
    CHECK("Status shows the algorithms in use with real parameters",
          has(status.body, "\"countMin\":{\"rows\":4") && has(status.body, "\"bloom\":{\"bits\":") &&
          has(status.body, "\"hashTable\":{\"devices\":") && has(status.body, "\"thresholds\":{\"scan\":50"));
    CHECK("Alerts carry their evidence (100 new connections)", has(al.body, "\"newConnections\":100"));
    CHECK("GET /api/device: exact and sketch counts agree (100)", has(dev.body, "\"exactFlows\":100") && has(dev.body, "\"sketchFlows\":100"));

    CHECK("POST /api/allow adds the device", has(call(post("/api/allow", "ip=10.0.0.99")).body, "10.0.0.99"));
    call(post("/api/session/start", start));
    for (int i = 0; i < 50 && svc.running(); i++) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    CHECK("An allowed device raises no alerts in the next session", call(get("/api/alerts")).body == "[]");
    CHECK("POST /api/allow with allowed=0 removes it", call(post("/api/allow", "ip=10.0.0.99&allowed=0")).body == "[]");

    HttpResponse run = call(get("/api/run", start));
    CHECK("GET /api/run returns the dashboard JSON", run.status == 200 && has(run.body, "\"summary\"") && has(run.body, "\"records\":200"));
    CHECK("Live events were recorded (start, window, end)", svc.lastEventId() >= 3);
    {
        auto events = svc.eventsAfter(0, 10);
        bool sawWindow = false, sawEnd = false;
        for (auto& e : events) { sawWindow |= has(e.second, "\"type\":\"window\""); sawEnd |= has(e.second, "\"type\":\"end\""); }
        CHECK("Event log holds a window event and an end event", sawWindow && sawEnd);
    }
    CHECK("A second start while running is refused", [&] {
        std::string e;
        SessionConfig c;
        configFromParams(parseQuery("dataset=tc02_random_10000.csv&speed=1"), c, e);
        bool first = svc.start(c, e);
        bool second = svc.start(c, e);
        svc.stop();
        return first && !second;
    }());

    // ---------- saved state: the alert log and the allow-list survive a restart ----------
    {
        MonitorService a("tests/test_data", "tests/no_models", results);
        HttpServer sa("127.0.0.1", 0, "web");
        registerRoutes(sa, a);
        sa.dispatch(post("/api/allow", "ip=10.0.0.7"));
        sa.dispatch(post("/api/session/start", start));
        for (int i = 0; i < 50 && a.running(); i++) std::this_thread::sleep_for(std::chrono::milliseconds(50));
        sa.dispatch(post("/api/alerts/status", "id=1&status=false-alarm"));
        CHECK("Alert log and allow-list are written to the results folder",
              fs::exists(a.alertsFile()) && fs::exists(a.allowListFile()));
    }                                                    // the first service is gone, as after a restart
    {
        MonitorService b("tests/test_data", "tests/no_models", results);
        HttpServer sb("127.0.0.1", 0, "web");
        registerRoutes(sb, b);
        CHECK("After a restart the allow-list is still there", has(sb.dispatch(get("/api/allow")).body, "10.0.0.7"));
        std::string alerts = sb.dispatch(get("/api/alerts", "limit=10")).body;
        CHECK("After a restart the alerts are still there, with their evidence",
              has(alerts, "10.0.0.99") && has(alerts, "\"newConnections\":100"));
        CHECK("After a restart an alert keeps its status (false alarm)",
              has(sb.dispatch(get("/api/alerts", "status=false-alarm")).body, "\"id\":1"));
        sb.dispatch(post("/api/allow", "ip=10.0.0.7&allowed=0"));
    }
    {
        { std::ofstream f(results + "/console_alerts.tsv", std::ios::app); f << "this line is damaged\n"; }
        MonitorService c("tests/test_data", "tests/no_models", results);
        CHECK("A damaged line in the saved log is skipped, the rest still loads",
              has(c.alertsJson(10, ""), "10.0.0.99") && c.allowListJson() == "[]");
    }
    {
        MonitorService d("tests/test_data", "tests/no_models", results + "/does/not/exist/yet");
        CHECK("A missing results folder starts empty without errors", d.alertsJson(10, "") == "[]" && d.allowListJson() == "[]");
    }
    std::error_code cleanup;
    fs::remove_all(results, cleanup);

    std::cout << "\n" << passed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}
