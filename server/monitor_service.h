#ifndef MONITOR_SERVICE_H
#define MONITOR_SERVICE_H

#include <atomic>
#include <condition_variable>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include "decision_tree.h"
#include "engine.h"
#include "traffic_source.h"

// The server's one entry point to the engine: live sessions, the alert log and analyst actions,
// device lookup, offline runs and experiment results. Thread-safe.

struct DatasetInfo {
    std::string id;          // relative path under the data folder, e.g. "ctu13/scenario11.csv"
    std::string kind;        // "ctu13", "caida", or "other"
    long long bytes = 0;
    bool labeled = false;    // CTU-13 has botnet labels; CAIDA does not
    std::string format;      // csv, zeek, nfdump, or unknown (from the first line)
    bool usable = false;     // a format the engine can read
};

struct SessionConfig {
    std::string dataset;             // id from datasets()
    std::string source = "replay";   // replay or follow
    std::string format = "auto";
    double speed = 10;               // replay speed (0 = as fast as possible)
    long reorder = 0;
    EngineSettings engine;           // memory, window, Bloom mode, analyst filters
    bool useTrees = true;            // models/tree_exact.txt and models/tree_approx.txt if present
};

struct AlertEntry {
    long long id;
    long window;
    double time;
    std::string ip, side, reason, status;   // side: exact or sketch; status: new, acknowledged, false-alarm
    long long value;
    bool labeledInfected;
    long long flows = 0, newConnections = 0, ports = 0, bytes = 0;
};

class MonitorService {
public:
    MonitorService(std::string dataDir, std::string modelDir, std::string resultsDir);
    ~MonitorService();

    std::vector<DatasetInfo> datasets() const;
    bool findDataset(const std::string& id, DatasetInfo& out) const;
    std::string datasetsJson() const;
    std::string modelsJson() const;

    // Live session (one at a time)
    bool start(const SessionConfig& cfg, std::string& error);
    void stop();
    bool running() const { return running_.load(); }
    std::string statusJson() const;

    // Events for the live stream: everything after `since`, waiting up to `waitMs` for something new.
    std::vector<std::pair<long long, std::string>> eventsAfter(long long since, int waitMs) const;
    long long lastEventId() const;

    std::string alertsJson(size_t limit, const std::string& status) const;
    bool setAlertStatus(long long id, const std::string& status, std::string& error);
    bool setAllowed(const std::string& ip, bool allowed, std::string& error);
    std::string allowListJson() const;
    std::string deviceJson(const std::string& ip) const;

    // Offline: one complete run over a dataset, returned as the dashboard JSON.
    bool runOnce(const SessionConfig& cfg, std::string& json, std::string& error) const;

    std::string experimentsJson() const;   // result CSV files written by bench / mlsweep

    // Files that keep the alert log and the allow-list across server restarts (in resultsDir).
    std::string alertsFile() const { return resultsDir_ + "/console_alerts.tsv"; }
    std::string allowListFile() const { return resultsDir_ + "/console_allowlist.txt"; }

private:
    std::string dataDir_, modelDir_, resultsDir_;

    // session state
    mutable std::mutex engineMutex_;       // guards the engine while it runs
    std::unique_ptr<Engine> engine_;
    std::unique_ptr<TrafficSource> source_;
    std::unique_ptr<ReorderSource> reorder_;
    DecisionTree treeExact_, treeApprox_;
    std::thread worker_;
    std::atomic<bool> running_{false};
    std::atomic<bool> stopFlag_{false};
    SessionConfig config_;
    std::string sourceText_;
    double startedAt_ = 0;
    std::atomic<long long> records_{0};
    double lastWindowWall_ = 0;
    long lastWindowRecords_ = 0;
    double recordsPerSecond_ = 0;
    size_t sketchBytes_ = 0;
    std::string endSummary_;

    // event log and alert log
    mutable std::mutex dataMutex_;
    mutable std::condition_variable eventsChanged_;
    std::deque<std::pair<long long, std::string>> events_;
    long long nextEventId_ = 1;
    std::deque<AlertEntry> alerts_;
    long long nextAlertId_ = 1;
    std::vector<std::string> allowList_;

    double lastAlertSave_ = 0;            // throttles alert-log writes to once per second

    void loadSavedState();                // alert log + allow-list from disk, at start-up
    void saveAlertsLocked();              // caller holds dataMutex_
    void saveAllowListLocked() const;     // caller holds dataMutex_
    void workerLoop();
    void onWindow(const Engine& e, size_t exactFrom, size_t approxFrom);
    void pushEvent(const std::string& type, const std::string& json);
    bool loadTrees(EngineSettings& s, std::string& error);
};

// Parses session settings from request parameters (shared by /api/session/start and /api/run).
bool configFromParams(const std::map<std::string, std::string>& p, SessionConfig& cfg, std::string& error);

#endif
