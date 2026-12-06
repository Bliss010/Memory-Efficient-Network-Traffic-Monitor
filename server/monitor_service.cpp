#include "monitor_service.h"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <sstream>
#include "export.h"
#include "json.h"
#include "min_heap.h"

namespace fs = std::filesystem;

static const size_t kMaxEvents = 300;     // the live stream keeps the most recent events
static const size_t kMaxAlerts = 5000;    // the alert log keeps the most recent alerts
static const size_t kAlertsPerEvent = 50;

static size_t exactBytesNow(const Engine& e) {
    return tableMemoryBytes(e.devices) + tableMemoryBytes(e.pairs) + tableMemoryBytes(e.winNew) +
           tableMemoryBytes(e.winFlows) + tableMemoryBytes(e.winBytes) + tableMemoryBytes(e.winPorts) +
           tableMemoryBytes(e.winPortCount);
}

static int treeDepth(const DecisionTree& t, int node = 0) {
    if (node < 0 || node >= static_cast<int>(t.nodes.size()) || t.nodes[node].feature < 0) return 0;
    int l = treeDepth(t, t.nodes[node].left), r = treeDepth(t, t.nodes[node].right);
    return 1 + (l > r ? l : r);
}

// The data structures the running engine is using, with their real parameters.
static void writeAlgorithms(Json& j, const Engine& e) {
    j.key("algorithms").beginObject();
    if (e.s.runExact) {
        size_t buckets = e.devices.bucketCount;
        j.key("hashTable").beginObject().key("devices").value(e.devices.size).key("buckets").value(buckets)
         .key("loadFactor").value(buckets ? static_cast<double>(e.devices.size) / buckets : 0.0)
         .key("connections").value(e.pairs.size).key("bytes").value(tableMemoryBytes(e.devices) + tableMemoryBytes(e.pairs)).endObject();
        j.key("minHeap").beginObject().key("k").value(e.s.k).endObject();
    }
    if (e.s.runApprox) {
        j.key("countMin").beginObject().key("rows").value(e.cmsDevices.depth).key("width").value(e.cmsDevices.width)
         .key("windowWidth").value(e.cmsWinFlows.width).key("sketches").value(5)
         .key("bytes").value(cmsMemoryBytes(e.cmsDevices) + cmsMemoryBytes(e.cmsWinNew) + cmsMemoryBytes(e.cmsWinFlows) +
                             cmsMemoryBytes(e.cmsWinBytes) + cmsMemoryBytes(e.cmsWinPorts)).endObject();
        const size_t filterBytes = connectionFilterBytes(e);
        int hashes = e.s.bloomMode == BLOOM_STABLE ? e.stable.hashes : 4;
        size_t inserted = e.s.bloomMode == BLOOM_STABLE ? e.stable.inserted
                        : e.s.bloomMode == BLOOM_SLIDING ? (e.slices.empty() ? 0 : e.slices[e.sliceCur].inserted)
                        : (e.bloomCur ? e.bloomCur->inserted : 0);
        j.key("bloom").beginObject().key("bits").value(filterBytes * 8).key("hashes").value(hashes)
         .key("mode").value(bloomModeName(e.s.bloomMode)).key("fill").value(currentBloomFill(e))
         .key("inserted").value(inserted)
         .key("bytes").value(filterBytes + bloomMemoryBytes(e.bloomPorts)).endObject();
        j.key("topCandidates").beginObject().key("k").value(e.topDevices.capacity).endObject();
    }
    if (e.s.treeExact || e.s.treeApprox) {
        const DecisionTree* t = e.s.treeApprox ? e.s.treeApprox : e.s.treeExact;
        j.key("tree").beginObject().key("nodes").value(t->nodes.size()).key("depth").value(treeDepth(*t))
         .key("decision").value(static_cast<double>(t->decision)).key("features").value(7).endObject();
    } else {
        j.key("thresholds").beginObject().key("scan").value(e.s.scanThreshold).key("flood").value(e.s.floodThreshold).endObject();
    }
    j.key("windowSeconds").value(e.s.windowSeconds);
    j.endObject();
}

static size_t sketchBytesOf(const Engine& e) {
    return cmsMemoryBytes(e.cmsDevices) + cmsMemoryBytes(e.cmsWinNew) + cmsMemoryBytes(e.cmsWinFlows) +
           cmsMemoryBytes(e.cmsWinBytes) + cmsMemoryBytes(e.cmsWinPorts) + connectionFilterBytes(e) +
           bloomMemoryBytes(e.bloomPorts) + topkMemoryBytes(e.topDevices) +
           topkMemoryBytes(e.candNew) + topkMemoryBytes(e.candFlows);
}

MonitorService::MonitorService(std::string dataDir, std::string modelDir, std::string resultsDir)
    : dataDir_(std::move(dataDir)), modelDir_(std::move(modelDir)), resultsDir_(std::move(resultsDir)) {
    loadSavedState();
}

// ---------- saved state: the alert log and the allow-list survive a restart ----------
// Alert log format: one alert per line, tab-separated, after a header line starting with '#':
// id, window, time, ip, side, reason, status, value, labeledInfected, flows, newConnections, ports, bytes
static std::vector<std::string> splitTabs(const std::string& line) {
    std::vector<std::string> out;
    size_t start = 0;
    while (true) {
        size_t tab = line.find('\t', start);
        out.push_back(line.substr(start, tab == std::string::npos ? std::string::npos : tab - start));
        if (tab == std::string::npos) break;
        start = tab + 1;
    }
    return out;
}

static bool cleanField(const std::string& s) {      // fields must not contain tabs or line breaks
    return s.find_first_of("\t\r\n") == std::string::npos;
}

void MonitorService::loadSavedState() {
    std::lock_guard<std::mutex> lk(dataMutex_);
    {
        std::ifstream f(allowListFile());
        std::string line;
        while (std::getline(f, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
            if (line.empty() || line[0] == '#' || line.size() > 64) continue;
            if (std::find(allowList_.begin(), allowList_.end(), line) == allowList_.end()) allowList_.push_back(line);
        }
    }
    std::ifstream f(alertsFile());
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        std::vector<std::string> v = splitTabs(line);
        if (v.size() != 13) continue;
        try {
            AlertEntry a{std::stoll(v[0]), std::stol(v[1]), std::stod(v[2]), v[3], v[4], v[5], v[6], std::stoll(v[7]), v[8] == "1"};
            a.flows = std::stoll(v[9]); a.newConnections = std::stoll(v[10]); a.ports = std::stoll(v[11]); a.bytes = std::stoll(v[12]);
            if (a.status != "new" && a.status != "acknowledged" && a.status != "false-alarm") continue;
            alerts_.push_back(a);
            if (alerts_.size() > kMaxAlerts) alerts_.pop_front();
            if (a.id >= nextAlertId_) nextAlertId_ = a.id + 1;
        } catch (...) {
            continue;                                    // skip a damaged line, keep the rest
        }
    }
}

void MonitorService::saveAlertsLocked() {
    std::error_code ec;
    fs::create_directories(resultsDir_, ec);
    std::string tmp = alertsFile() + ".tmp";
    {
        std::ofstream f(tmp, std::ios::trunc);
        if (!f) return;                                  // results folder not writable: keep running
        f << "# Sketch-Radar alert log: id window time ip side reason status value labeledInfected flows newConnections ports bytes\n";
        for (const AlertEntry& a : alerts_) {
            if (!cleanField(a.ip) || !cleanField(a.side) || !cleanField(a.reason) || !cleanField(a.status)) continue;
            f << a.id << '\t' << a.window << '\t' << a.time << '\t' << a.ip << '\t' << a.side << '\t' << a.reason << '\t'
              << a.status << '\t' << a.value << '\t' << (a.labeledInfected ? 1 : 0) << '\t' << a.flows << '\t'
              << a.newConnections << '\t' << a.ports << '\t' << a.bytes << '\n';
        }
    }
    fs::rename(tmp, alertsFile(), ec);                   // replace in one step, so a crash never leaves half a file
    lastAlertSave_ = wallSeconds();
}

void MonitorService::saveAllowListLocked() const {
    std::error_code ec;
    fs::create_directories(resultsDir_, ec);
    std::string tmp = allowListFile() + ".tmp";
    {
        std::ofstream f(tmp, std::ios::trunc);
        if (!f) return;
        f << "# Sketch-Radar allow-list: one device per line; these devices are never alerted on\n";
        for (const std::string& ip : allowList_) if (cleanField(ip)) f << ip << '\n';
    }
    fs::rename(tmp, allowListFile(), ec);
}

MonitorService::~MonitorService() { stop(); }

// ---------- datasets and models ----------
std::vector<DatasetInfo> MonitorService::datasets() const {
    std::vector<DatasetInfo> out;
    std::error_code ec;
    if (!fs::exists(dataDir_, ec)) return out;
    for (auto it = fs::recursive_directory_iterator(dataDir_, ec); !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
        if (!it->is_regular_file(ec) || it->path().extension() != ".csv") continue;
        DatasetInfo d;
        d.id = fs::relative(it->path(), dataDir_, ec).generic_string();
        std::string lower = d.id;
        for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        d.kind = lower.find("ctu13") != std::string::npos ? "ctu13" : lower.find("caida") != std::string::npos ? "caida" : "other";
        d.labeled = d.kind == "ctu13";
        d.bytes = static_cast<long long>(it->file_size(ec));
        std::ifstream f(it->path());                 // recognise the format from the first line
        std::string first;
        std::getline(f, first);
        if (first.rfind("timestamp,src_ip,dst_ip", 0) == 0) d.format = "csv";
        else if (!first.empty() && first[0] == '#') d.format = "zeek";
        else if (first.rfind("ts,", 0) == 0 && first.find(",sa,") != std::string::npos) d.format = "nfdump";
        else d.format = "unknown";
        d.usable = d.format != "unknown";
        out.push_back(d);
    }
    std::sort(out.begin(), out.end(), [](const DatasetInfo& a, const DatasetInfo& b) { return a.id < b.id; });
    return out;
}

bool MonitorService::findDataset(const std::string& id, DatasetInfo& out) const {
    for (const DatasetInfo& d : datasets())          // only files we listed: no arbitrary paths
        if (d.id == id) { out = d; return true; }
    return false;
}

std::string MonitorService::datasetsJson() const {
    Json j;
    j.beginArray();
    for (const DatasetInfo& d : datasets()) {
        j.beginObject().key("id").value(d.id).key("kind").value(d.kind).key("bytes").value(d.bytes)
         .key("labeled").value(d.labeled).key("format").value(d.format).key("usable").value(d.usable).endObject();
    }
    j.endArray();
    return j.str();
}

std::string MonitorService::modelsJson() const {
    Json j;
    j.beginArray();
    std::error_code ec;
    if (fs::exists(modelDir_, ec)) {
        for (auto& f : fs::directory_iterator(modelDir_, ec)) {
            if (f.path().extension() != ".txt") continue;
            DecisionTree t;
            if (!loadTree(t, f.path().string())) continue;
            j.beginObject().key("name").value(f.path().filename().string()).key("side").value(t.side)
             .key("nodes").value(t.nodes.size()).endObject();
        }
    }
    j.endArray();
    return j.str();
}

// ---------- settings from request parameters ----------
static bool number(const std::map<std::string, std::string>& p, const std::string& name, double lo, double hi,
                   double& out, std::string& error) {
    auto it = p.find(name);
    if (it == p.end() || it->second.empty()) return true;   // keep the default
    try {
        size_t used = 0;
        double v = std::stod(it->second, &used);
        if (used != it->second.size() || v < lo || v > hi) throw 1;
        out = v;
        return true;
    } catch (...) {
        std::ostringstream o;
        o << name << " must be a number from " << lo << " to " << hi;
        error = o.str();
        return false;
    }
}

bool configFromParams(const std::map<std::string, std::string>& p, SessionConfig& cfg, std::string& error) {
    auto get = [&](const std::string& k, const std::string& d) { auto it = p.find(k); return it == p.end() ? d : it->second; };
    cfg.dataset = get("dataset", "");
    if (cfg.dataset.empty()) { error = "dataset is required (see /api/datasets)"; return false; }
    cfg.source = get("source", "replay");
    if (cfg.source != "replay" && cfg.source != "follow") { error = "source must be replay or follow"; return false; }
    cfg.format = get("format", "auto");
    LineFormat f;
    if (!parseFormat(cfg.format, f)) { error = "format must be auto, csv, zeek, tshark or nfdump"; return false; }
    double mem = static_cast<double>(cfg.engine.memoryKB), win = cfg.engine.windowSeconds, k = cfg.engine.k,
           scan = static_cast<double>(cfg.engine.scanThreshold), flood = static_cast<double>(cfg.engine.floodThreshold),
           minFlows = static_cast<double>(cfg.engine.minFlows), reorder = static_cast<double>(cfg.reorder);
    if (!number(p, "speed", 0, 10000, cfg.speed, error) || !number(p, "mem", 8, 65536, mem, error) ||
        !number(p, "window", 0.01, 3600, win, error) || !number(p, "k", 1, 100, k, error) ||
        !number(p, "scan", 0, 1e9, scan, error) || !number(p, "flood", 0, 1e9, flood, error) ||
        !number(p, "minFlows", 1, 1e6, minFlows, error) || !number(p, "reorder", 0, 5e6, reorder, error))
        return false;
    cfg.engine.memoryKB = static_cast<long>(mem);
    cfg.engine.windowSeconds = win;
    cfg.engine.k = static_cast<int>(k);
    cfg.engine.scanThreshold = static_cast<long>(scan);
    cfg.engine.floodThreshold = static_cast<long>(flood);
    cfg.engine.minFlows = static_cast<long>(minFlows);
    cfg.reorder = static_cast<long>(reorder);
    std::string bloom = get("bloom", "rotate");
    if (bloom == "never") cfg.engine.bloomMode = BLOOM_NEVER;
    else if (bloom == "reset") cfg.engine.bloomMode = BLOOM_RESET;
    else if (bloom == "rotate") cfg.engine.bloomMode = BLOOM_ROTATE;
    else { error = "bloom must be never, reset or rotate"; return false; }
    std::string trees = get("trees", "1");
    cfg.useTrees = trees != "0" && trees != "false";
    cfg.engine.localNets.clear();
    std::string nets = get("localNet", "");
    if (!nets.empty() && !parseIpNets(nets, cfg.engine.localNets)) { error = "localNet must look like 147.32.0.0/16 or 2001:db8::/32"; return false; }
    return true;
}

bool MonitorService::loadTrees(EngineSettings& s, std::string& error) {
    s.treeExact = s.treeApprox = nullptr;
    (void)error;
    if (loadTree(treeExact_, modelDir_ + "/tree_exact.txt") && treeExact_.side == "exact") s.treeExact = &treeExact_;
    if (loadTree(treeApprox_, modelDir_ + "/tree_approx.txt") && treeApprox_.side == "approx") s.treeApprox = &treeApprox_;
    return s.treeExact || s.treeApprox;
}

// ---------- live session ----------
bool MonitorService::start(const SessionConfig& cfgIn, std::string& error) {
    if (running_) { error = "a session is already running; stop it first"; return false; }
    if (worker_.joinable()) worker_.join();
    DatasetInfo d;
    if (!findDataset(cfgIn.dataset, d)) { error = "unknown dataset " + cfgIn.dataset; return false; }
    SessionConfig cfg = cfgIn;
    LineFormat fmt;
    parseFormat(cfg.format, fmt);
    std::string path = dataDir_ + "/" + d.id;
    stopFlag_ = false;
    if (cfg.source == "follow") {
        auto s = std::make_unique<FollowSource>(path, fmt, &stopFlag_, true);
        if (!s->ok()) { error = "cannot open " + d.id; return false; }
        source_ = std::move(s);
    } else {
        auto s = std::make_unique<ReplaySource>(path, fmt, cfg.speed, &stopFlag_);
        if (!s->ok()) { error = "cannot open " + d.id; return false; }
        source_ = std::move(s);
    }
    reorder_.reset();
    if (cfg.reorder > 1) reorder_ = std::make_unique<ReorderSource>(*source_, static_cast<size_t>(cfg.reorder));

    cfg.engine.keepHistory = false;
    if (cfg.useTrees) loadTrees(cfg.engine, error);
    else cfg.engine.treeExact = cfg.engine.treeApprox = nullptr;
    {
        std::lock_guard<std::mutex> lk(dataMutex_);
        cfg.engine.allowList = allowList_;
        if (!alerts_.empty()) {                      // keep the previous session's alerts in a backup file
            std::error_code ec;
            fs::copy_file(alertsFile(), resultsDir_ + "/console_alerts_previous.tsv", fs::copy_options::overwrite_existing, ec);
        }
        alerts_.clear();
        nextAlertId_ = 1;                            // each session numbers its alerts from 1
        saveAlertsLocked();
        events_.clear();
        endSummary_.clear();
    }
    {
        std::lock_guard<std::mutex> lk(engineMutex_);
        if (engine_) engineFree(*engine_);
        engine_ = std::make_unique<Engine>();
        if (!engineBegin(*engine_, cfg.engine)) { engine_.reset(); error = "invalid settings"; return false; }
        engine_->onWindow = [this](const Engine& e, size_t ef, size_t af) { onWindow(e, ef, af); };
        sketchBytes_ = sketchBytesOf(*engine_);
    }
    config_ = cfg;
    sourceText_ = (reorder_ ? reorder_->describe() : source_->describe());
    records_ = 0;
    startedAt_ = wallSeconds();
    lastWindowWall_ = startedAt_;
    lastWindowRecords_ = 0;
    recordsPerSecond_ = 0;
    running_ = true;
    {
        Json j;
        j.beginObject().key("dataset").value(d.id).key("source").value(sourceText_)
         .key("detector").value(cfg.engine.treeExact || cfg.engine.treeApprox ? "decision trees" : "thresholds").endObject();
        pushEvent("start", j.str());
    }
    worker_ = std::thread([this] { workerLoop(); });
    return true;
}

void MonitorService::workerLoop() {
    TrafficSource* feed = reorder_ ? static_cast<TrafficSource*>(reorder_.get()) : source_.get();
    Record rec;
    while (!stopFlag_ && feed->next(rec)) {
        std::lock_guard<std::mutex> lk(engineMutex_);
        engineProcess(*engine_, rec);
        records_++;
    }
    Json j;
    {
        std::lock_guard<std::mutex> lk(engineMutex_);
        engineEnd(*engine_);
        const EngineResults& r = engine_->r;
        j.beginObject().key("records").value(static_cast<long long>(records_.load())).key("windows").value(r.windows)
         .key("badLines").value(feed->badLines).key("outOfOrder").value(r.outOfOrder)
         .key("stopped").value(stopFlag_.load()).key("infectedHosts").value(r.totalAttackers)
         .key("caughtExact").value(r.exact.hostsCaught).key("caughtSketch").value(r.approx.hostsCaught)
         .key("exactPeakBytes").value(r.exactPeakBytes).key("sketchBytes").value(sketchBytes_)
         .key("seconds").value(wallSeconds() - startedAt_).endObject();
    }
    {
        std::lock_guard<std::mutex> lk(dataMutex_);
        endSummary_ = j.str();
        saveAlertsLocked();                          // every alert of the finished session is on disk
    }
    pushEvent("end", j.str());
    running_ = false;
}

void MonitorService::stop() {
    stopFlag_ = true;
    if (worker_.joinable()) worker_.join();
}

void MonitorService::onWindow(const Engine& e, size_t exactFrom, size_t approxFrom) {
    // Runs on the worker thread while it holds engineMutex_.
    const WindowSummary& w = e.r.windowList.back();
    double now = wallSeconds();
    long long recs = records_.load();
    if (now > lastWindowWall_) recordsPerSecond_ = (recs - lastWindowRecords_) / (now - lastWindowWall_);
    lastWindowWall_ = now;
    lastWindowRecords_ = static_cast<long>(recs);

    std::vector<AlertEntry> fresh;
    auto collect = [&](const std::vector<Alert>& list, size_t from, const char* side) {
        for (size_t i = from; i < list.size(); i++) {
            const Alert& a = list[i];
            AlertEntry entry{0, a.window, a.time, a.ip, side, a.reason, "new", a.value, a.isAttacker};
            entry.flows = a.flows; entry.newConnections = a.newConnections; entry.ports = a.ports; entry.bytes = a.bytes;
            fresh.push_back(entry);
        }
    };
    collect(e.r.approxAlerts, approxFrom, "sketch");
    collect(e.r.exactAlerts, exactFrom, "exact");

    Json j;
    j.beginObject().key("window").value(w.index).key("start").value(w.start).key("flows").value(w.flows)
     .key("attackFlows").value(w.attackFlows).key("attackersActive").value(w.attackersActive)
     .key("alertsExact").value(e.r.exactAlerts.size() - exactFrom).key("alertsSketch").value(e.r.approxAlerts.size() - approxFrom)
     .key("bloomFill").value(w.bloomFill).key("records").value(recs).key("recordsPerSecond").value(recordsPerSecond_)
     .key("exactBytes").value(exactBytesNow(e)).key("sketchBytes").value(sketchBytes_)
     .key("devicesExact").value(e.devices.size).key("outOfOrder").value(e.r.outOfOrder)
     .key("caughtExact").value(e.caughtE.size).key("caughtSketch").value(e.caughtA.size)
     .key("infectedSeen").value(e.allAttackers.size);

    {
        std::lock_guard<std::mutex> lk(dataMutex_);
        j.key("alerts").beginArray();
        size_t perSide[2] = {0, 0};
        for (AlertEntry& a : fresh) {
            a.id = nextAlertId_++;
            alerts_.push_back(a);
            if (alerts_.size() > kMaxAlerts) alerts_.pop_front();
            size_t& n = perSide[a.side == "sketch" ? 0 : 1];
            if (n++ >= kAlertsPerEvent) continue;
            j.beginObject().key("id").value(a.id).key("ip").value(a.ip).key("side").value(a.side).key("reason").value(a.reason)
             .key("value").value(a.value).key("labeledInfected").value(a.labeledInfected)
             .key("flows").value(a.flows).key("newConnections").value(a.newConnections).key("ports").value(a.ports)
             .key("bytes").value(a.bytes).endObject();
        }
        j.endArray();
        if (!fresh.empty() && now - lastAlertSave_ >= 1.0) saveAlertsLocked();
    }
    // Top talkers: the sketch's candidates every window; the exact min-heap while the table is small enough.
    std::vector<DeviceCount> top(e.topDevices.size);
    int n = topkSorted(e.topDevices, top.data());
    j.key("topSketch").beginArray();
    for (int i = 0; i < n; i++) j.beginObject().key("ip").value(top[i].ip).key("count").value(top[i].count).endObject();
    j.endArray();
    if (e.s.runExact && e.devices.size < 300000) {
        std::vector<DeviceCount> te(10);
        int m = heapTopK(e.devices, 10, te.data());
        j.key("topExact").beginArray();
        for (int i = 0; i < m; i++) j.beginObject().key("ip").value(te[i].ip).key("count").value(te[i].count).endObject();
        j.endArray();
    }
    j.endObject();
    pushEvent("window", j.str());
}

void MonitorService::pushEvent(const std::string& type, const std::string& json) {
    {
        std::lock_guard<std::mutex> lk(dataMutex_);
        long long id = nextEventId_++;
        std::string body = "{\"id\":" + std::to_string(id) + ",\"type\":\"" + type + "\"" +
                           (json.size() > 2 ? "," + json.substr(1) : std::string("}"));
        events_.emplace_back(id, body);
        if (events_.size() > kMaxEvents) events_.pop_front();
    }
    eventsChanged_.notify_all();
}

std::vector<std::pair<long long, std::string>> MonitorService::eventsAfter(long long since, int waitMs) const {
    std::unique_lock<std::mutex> lk(dataMutex_);
    auto ready = [&] { return !events_.empty() && events_.back().first > since; };
    if (!ready()) eventsChanged_.wait_for(lk, std::chrono::milliseconds(waitMs), ready);
    std::vector<std::pair<long long, std::string>> out;
    for (const auto& ev : events_)
        if (ev.first > since) out.push_back(ev);
    return out;
}

long long MonitorService::lastEventId() const {
    std::lock_guard<std::mutex> lk(dataMutex_);
    return nextEventId_ - 1;
}

std::string MonitorService::statusJson() const {
    Json j;
    std::lock_guard<std::mutex> le(engineMutex_);
    j.beginObject().key("running").value(running_.load());
    if (engine_) {
        const Engine& e = *engine_;
        j.key("dataset").value(config_.dataset).key("source").value(sourceText_)
         .key("detector").value(e.s.treeExact || e.s.treeApprox ? "decision trees" : "thresholds")
         .key("elapsed").value(wallSeconds() - startedAt_).key("records").value(static_cast<long long>(records_.load()))
         .key("recordsPerSecond").value(recordsPerSecond_).key("windows").value(e.windowIndex)
         .key("badLines").value(source_ ? source_->badLines : 0).key("outOfOrder").value(e.r.outOfOrder)
         .key("exactBytes").value(exactBytesNow(e)).key("sketchBytes").value(sketchBytes_)
         .key("devicesExact").value(e.devices.size).key("bloomFill").value(currentBloomFill(e))
         .key("infectedSeen").value(e.allAttackers.size).key("caughtExact").value(e.caughtE.size).key("caughtSketch").value(e.caughtA.size)
         .key("settings").beginObject().key("memoryKB").value(e.s.memoryKB).key("windowSeconds").value(e.s.windowSeconds)
         .key("bloom").value(bloomModeName(e.s.bloomMode)).key("speed").value(config_.speed).key("minFlows").value(e.s.minFlows)
         .key("localNets").value(e.s.localNets.size()).key("reorder").value(static_cast<long long>(config_.reorder)).endObject();
        writeAlgorithms(j, e);
        std::lock_guard<std::mutex> ld(dataMutex_);
        if (!endSummary_.empty()) j.key("end").raw(endSummary_);
    }
    j.endObject();
    return j.str();
}

// ---------- alerts, allow-list, devices ----------
std::string MonitorService::alertsJson(size_t limit, const std::string& status) const {
    std::lock_guard<std::mutex> lk(dataMutex_);
    Json j;
    j.beginArray();
    size_t n = 0;
    for (auto it = alerts_.rbegin(); it != alerts_.rend() && n < limit; ++it) {   // newest first
        if (!status.empty() && it->status != status) continue;
        j.beginObject().key("id").value(it->id).key("window").value(it->window).key("time").value(it->time)
         .key("ip").value(it->ip).key("side").value(it->side).key("reason").value(it->reason).key("value").value(it->value)
         .key("labeledInfected").value(it->labeledInfected).key("status").value(it->status)
         .key("flows").value(it->flows).key("newConnections").value(it->newConnections).key("ports").value(it->ports)
         .key("bytes").value(it->bytes).endObject();
        n++;
    }
    j.endArray();
    return j.str();
}

bool MonitorService::setAlertStatus(long long id, const std::string& status, std::string& error) {
    if (status != "new" && status != "acknowledged" && status != "false-alarm") {
        error = "status must be new, acknowledged or false-alarm";
        return false;
    }
    std::lock_guard<std::mutex> lk(dataMutex_);
    for (AlertEntry& a : alerts_)
        if (a.id == id) { a.status = status; saveAlertsLocked(); return true; }
    error = "no alert with id " + std::to_string(id);
    return false;
}

bool MonitorService::setAllowed(const std::string& ip, bool allowed, std::string& error) {
    if (ip.empty() || ip.size() > 64) { error = "ip is required"; return false; }
    std::lock_guard<std::mutex> le(engineMutex_);
    std::lock_guard<std::mutex> ld(dataMutex_);
    auto it = std::find(allowList_.begin(), allowList_.end(), ip);
    if (allowed && it == allowList_.end()) allowList_.push_back(ip);
    if (!allowed && it != allowList_.end()) allowList_.erase(it);
    saveAllowListLocked();
    if (engine_) {                                   // takes effect in the running session immediately
        if (allowed && hashCount(engine_->allowed, ip) == 0) hashUpdate(engine_->allowed, ip);
        if (!allowed) tableRemove(engine_->allowed, ip);
    }
    return true;
}

std::string MonitorService::allowListJson() const {
    std::lock_guard<std::mutex> lk(dataMutex_);
    Json j;
    j.beginArray();
    for (const std::string& ip : allowList_) j.value(ip);
    j.endArray();
    return j.str();
}

std::string MonitorService::deviceJson(const std::string& ip) const {
    Json j;
    std::lock_guard<std::mutex> le(engineMutex_);
    j.beginObject().key("ip").value(ip);
    if (engine_) {
        const Engine& e = *engine_;
        j.key("exactFlows").value(hashCount(e.devices, ip))
         .key("sketchFlows").value(static_cast<long long>(e.s.runApprox ? cmsEstimate(e.cmsDevices, ip) : 0))
         .key("window").beginObject()
            .key("exactFlows").value(hashCount(e.winFlows, ip)).key("exactNew").value(hashCount(e.winNew, ip))
            .key("exactBytes").value(hashCount(e.winBytes, ip)).key("exactPorts").value(hashCount(e.winPortCount, ip))
            .key("sketchFlows").value(static_cast<long long>(e.s.runApprox ? cmsEstimate(e.cmsWinFlows, ip) : 0))
            .key("sketchNew").value(static_cast<long long>(e.s.runApprox ? cmsEstimate(e.cmsWinNew, ip) : 0))
            .key("sketchBytes").value(static_cast<long long>(e.s.runApprox ? cmsEstimate(e.cmsWinBytes, ip) : 0))
            .key("sketchPorts").value(static_cast<long long>(e.s.runApprox ? cmsEstimate(e.cmsWinPorts, ip) : 0))
         .endObject()
         .key("local").value(e.s.localNets.empty() || inNetworks(ip, e.s.localNets))
         .key("allowed").value(hashCount(e.allowed, ip) > 0)
         .key("labeledInfected").value(hashCount(e.allAttackers, ip) > 0);
    }
    std::lock_guard<std::mutex> ld(dataMutex_);
    j.key("alerts").beginArray();
    size_t n = 0;
    for (auto it = alerts_.rbegin(); it != alerts_.rend() && n < 30; ++it) {
        if (it->ip != ip) continue;
        j.beginObject().key("id").value(it->id).key("window").value(it->window).key("side").value(it->side)
         .key("reason").value(it->reason).key("value").value(it->value).key("status").value(it->status).endObject();
        n++;
    }
    j.endArray().endObject();
    return j.str();
}

// ---------- offline run and experiments ----------
bool MonitorService::runOnce(const SessionConfig& cfgIn, std::string& json, std::string& error) const {
    DatasetInfo d;
    if (!findDataset(cfgIn.dataset, d)) { error = "unknown dataset " + cfgIn.dataset; return false; }
    EngineSettings s = cfgIn.engine;
    DecisionTree te, ta;
    s.treeExact = s.treeApprox = nullptr;
    if (cfgIn.useTrees) {
        if (loadTree(te, modelDir_ + "/tree_exact.txt") && te.side == "exact") s.treeExact = &te;
        if (loadTree(ta, modelDir_ + "/tree_approx.txt") && ta.side == "approx") s.treeApprox = &ta;
    }
    EngineResults r;
    long bad = 0;
    if (!runFile(dataDir_ + "/" + d.id, s, r, bad, error)) return false;
    std::ostringstream o;
    writeDashboardJson(o, d.id, s, r);
    json = o.str();
    if (!json.empty() && json.back() == '\n') json.pop_back();
    return true;
}

std::string MonitorService::experimentsJson() const {
    Json j;
    j.beginArray();
    std::error_code ec;
    if (fs::exists(resultsDir_, ec)) {
        std::vector<fs::path> files;
        for (auto& f : fs::directory_iterator(resultsDir_, ec))
            if (f.path().extension() == ".csv" && f.path().filename().string().rfind("features_", 0) != 0) files.push_back(f.path());
        std::sort(files.begin(), files.end());
        for (const fs::path& f : files) {
            std::ifstream in(f);
            std::ostringstream ss;
            ss << in.rdbuf();
            std::string content = ss.str();
            if (content.size() > 512 * 1024) continue;                // keep responses small
            j.beginObject().key("name").value(f.filename().string()).key("csv").value(content).endObject();
        }
    }
    j.endArray();
    return j.str();
}
