#include "api.h"
#include "json.h"

static HttpResponse ok(const std::string& json) { HttpResponse r; r.body = json; return r; }

static HttpResponse fail(int status, const std::string& message) {
    HttpResponse r;
    r.status = status;
    Json j;
    j.beginObject().key("error").value(message).endObject();
    r.body = j.str();
    return r;
}

static bool toLong(const std::string& s, long long& out) {
    try {
        size_t used = 0;
        out = std::stoll(s, &used);
        return used == s.size();
    } catch (...) { return false; }
}

void registerRoutes(HttpServer& server, MonitorService& svc) {
    server.handle("GET", "/api/health", [&](const HttpRequest&) {
        Json j;
        j.beginObject().key("ok").value(true).key("service").value("memory-efficient-network-traffic-monitor")
         .key("running").value(svc.running()).endObject();
        return ok(j.str());
    });
    server.handle("GET", "/api/datasets", [&](const HttpRequest&) { return ok(svc.datasetsJson()); });
    server.handle("GET", "/api/models", [&](const HttpRequest&) { return ok(svc.modelsJson()); });
    server.handle("GET", "/api/status", [&](const HttpRequest&) { return ok(svc.statusJson()); });

    server.handle("POST", "/api/session/start", [&](const HttpRequest& req) {
        SessionConfig cfg;
        std::string error;
        if (!configFromParams(req.query, cfg, error)) return fail(400, error);
        if (!svc.start(cfg, error)) return fail(svc.running() ? 409 : 400, error);
        return ok(svc.statusJson());
    });
    server.handle("POST", "/api/session/stop", [&](const HttpRequest&) {
        svc.stop();
        return ok(svc.statusJson());
    });

    server.handle("GET", "/api/alerts", [&](const HttpRequest& req) {
        long long limit = 200;
        std::string l = req.param("limit");
        if (!l.empty() && (!toLong(l, limit) || limit < 1 || limit > 5000)) return fail(400, "limit must be 1 to 5000");
        return ok(svc.alertsJson(static_cast<size_t>(limit), req.param("status")));
    });
    server.handle("POST", "/api/alerts/status", [&](const HttpRequest& req) {
        long long id;
        std::string error;
        if (!toLong(req.param("id"), id)) return fail(400, "id must be a number");
        if (!svc.setAlertStatus(id, req.param("status"), error)) return fail(error.rfind("no alert", 0) == 0 ? 404 : 400, error);
        Json j;
        j.beginObject().key("id").value(id).key("status").value(req.param("status")).endObject();
        return ok(j.str());
    });

    server.handle("GET", "/api/allow", [&](const HttpRequest&) { return ok(svc.allowListJson()); });
    server.handle("POST", "/api/allow", [&](const HttpRequest& req) {
        std::string error;
        bool allowed = req.param("allowed", "1") != "0";
        if (!svc.setAllowed(req.param("ip"), allowed, error)) return fail(400, error);
        return ok(svc.allowListJson());
    });

    server.handle("GET", "/api/device", [&](const HttpRequest& req) {
        std::string ip = req.param("ip");
        if (ip.empty() || ip.size() > 64) return fail(400, "ip is required");
        return ok(svc.deviceJson(ip));
    });

    server.handle("GET", "/api/run", [&](const HttpRequest& req) {
        SessionConfig cfg;
        std::string error, json;
        if (!configFromParams(req.query, cfg, error)) return fail(400, error);
        if (!svc.runOnce(cfg, json, error)) return fail(400, error);
        return ok(json);
    });

    server.handle("GET", "/api/experiments", [&](const HttpRequest&) { return ok(svc.experimentsJson()); });

    // Live stream (server-sent events): every window as it closes, plus start and end events.
    server.stream("/api/stream", [&](const HttpRequest& req, EventStream& out) {
        long long since = svc.lastEventId();
        std::string s = req.param("since");
        if (!s.empty()) toLong(s, since);
        if (!out.send("status", svc.statusJson())) return;
        int idle = 0;
        while (!out.stopping()) {
            auto events = svc.eventsAfter(since, 1000);
            if (events.empty()) {
                if (++idle >= 15) {                     // keep-alive every ~15 s
                    idle = 0;
                    if (!out.comment("keep-alive")) return;
                }
                continue;
            }
            idle = 0;
            for (const auto& ev : events) {
                since = ev.first;
                size_t t = ev.second.find("\"type\":\"");
                std::string type = t == std::string::npos ? "message" : ev.second.substr(t + 8, ev.second.find('"', t + 8) - (t + 8));
                if (!out.send(type, ev.second)) return;
            }
        }
    });
}
