#ifndef ENGINE_H
#define ENGINE_H

#include <ostream>
#include <string>
#include <vector>
#include "record.h"
#include "monitor_types.h"
#include "exact_table.h"
#include "count_min_sketch.h"
#include "approx_topk.h"
#include "bloom_filter.h"
#include "decision_tree.h"

// How the Bloom filter is reset between time windows.
enum BloomMode { BLOOM_NEVER = 0, BLOOM_RESET = 1, BLOOM_ROTATE = 2 };
std::string bloomModeName(int mode);

struct EngineSettings {
    bool runExact = true;          // Approach A: hash tables + min-heap
    bool runApprox = true;         // Approach B: Count-Min Sketch + Bloom filter + candidate lists
    bool evaluate = true;          // compare alerts with labels and approximate with exact
    long memoryKB = 256;           // memory budget for ALL approximate structures together
    int k = 10;                    // top-k devices
    long scanThreshold = 100;      // new connections per window before a "scan" alert
    long floodThreshold = 5000;    // flows per window before a "flood" alert
    double windowSeconds = 60;     // window length in traffic time
    int bloomMode = BLOOM_ROTATE;
    int candidates = 64;           // size of the approximate per-window candidate lists
    std::ostream* featuresOut = nullptr;   // if set, one feature row per device per window
    const DecisionTree* treeExact = nullptr;    // if set, alerts come from these trees instead of thresholds
    const DecisionTree* treeApprox = nullptr;
};

struct Alert {
    long window;
    double time;
    std::string ip;
    std::string reason;   // "scan", "flood", "scan+flood", or "tree"
    long value;           // new connections (scan) or flows (flood) in the window
    bool isAttacker;      // sent labeled attack flows in this window
    bool isKnownNormal;   // sent verified-normal flows (and no attack flows) in this window
};

struct WindowSummary {
    long index;
    double start;
    long flows;
    long attackFlows;
    int attackersActive;
    int exactAlerts, exactCorrect;
    int approxAlerts, approxCorrect;
    double bloomFill;
};

struct Detection {
    long tp = 0, fp = 0, fn = 0;
    int hostsCaught = 0, falseHosts = 0;
    double precision() const { return tp + fp ? double(tp) / (tp + fp) : 0; }
    double recall() const { return tp + fn ? double(tp) / (tp + fn) : 0; }
    double f1() const { double p = precision(), r = recall(); return p + r ? 2 * p * r / (p + r) : 0; }
};

struct EngineResults {
    long records = 0;
    long attackFlows = 0;
    int totalAttackers = 0;
    long windows = 0;
    double seconds = 0;                 // wall time of the run
    size_t exactPeakBytes = 0;
    size_t approxBytes = 0;
    // accuracy of approximate vs exact
    double cmsAverageRelativeError = 0;   // mean over devices of (estimate - true) / true
    double cmsWeightedError = 0;          // total overcount / total true count (size-aware)
    long cmsMaxOvercount = 0;
    long cmsUndercounts = 0;
    int topkMatches = 0;
    long trulyNewConnections = 0;
    long bloomMissedNew = 0;            // truly new connections the Bloom filter called "seen"
    Detection exact, approx;
    std::vector<DeviceCount> topExact, topApprox;
    std::vector<WindowSummary> windowList;
    std::vector<Alert> exactAlerts, approxAlerts;
};

// The streaming engine. Call engineBegin, then engineProcess for each record, then engineEnd.
struct Engine {
    EngineSettings s;
    EngineResults r;
    bool started = false;
    double windowStart = 0;
    long windowIndex = 0;
    long windowFlows = 0, windowAttackFlows = 0;
    // exact side
    ExactTable devices, pairs, winNew, winFlows, winBytes, winPorts, winPortCount;
    // approximate side
    CountMinSketch cmsDevices, cmsWinNew, cmsWinFlows, cmsWinBytes, cmsWinPorts;
    ApproxTopK topDevices, candNew, candFlows;
    BloomFilter bloomA, bloomB, bloomPorts;
    BloomFilter* bloomCur = nullptr;
    BloomFilter* bloomPrev = nullptr;
    // ground truth and bookkeeping
    ExactTable winAttackers, winNormal, allAttackers, alertedE, alertedA, caughtE, caughtA, falseE, falseA;
};

bool engineBegin(Engine& e, const EngineSettings& s);
void engineProcess(Engine& e, const Record& rec);
void engineEnd(Engine& e);
void engineFree(Engine& e);

// Streams a CSV file through the engine (one line at a time).
// Returns false if the file cannot be opened. badLines counts skipped lines.
bool runFile(const std::string& path, const EngineSettings& s, EngineResults& out,
             long& badLines, std::string& error);

// Loads all records (used by the benchmark so file reading is not timed).
bool loadRecords(const std::string& path, std::vector<Record>& recs, long& badLines);
void runRecords(const std::vector<Record>& recs, const EngineSettings& s, EngineResults& out);

#endif
