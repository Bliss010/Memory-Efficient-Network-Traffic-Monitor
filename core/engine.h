#ifndef ENGINE_H
#define ENGINE_H

#include <functional>
#include <ostream>
#include <string>
#include <vector>
#include "record.h"
#include "monitor_types.h"
#include "exact_table.h"
#include "count_min_sketch.h"
#include "approx_topk.h"
#include "bloom_filter.h"
#include "stable_bloom.h"
#include "decision_tree.h"

// A network such as 147.32.0.0/16 or 2001:db8::/32 ("home network" in tools like Zeek and Snort).
struct IpNet {
    unsigned int address = 0;       // IPv4: network address and mask
    unsigned int mask = 0;
    bool v6 = false;                // IPv6: 16-byte network address and prefix length
    unsigned char address6[16] = {};
    int prefix6 = 0;
};
// Parses "a.b.c.d/len" or an IPv6 network like "2001:db8::/32" (or a single address).
// Returns false if the text is not a valid network.
bool parseIpNet(const std::string& text, IpNet& out);
// Parses a comma-separated list of networks (IPv4 and IPv6 can be mixed).
bool parseIpNets(const std::string& text, std::vector<IpNet>& out);
// Parses an IPv6 address, including the "::" shorthand and a trailing IPv4 part (::ffff:1.2.3.4).
bool parseIpv6(const std::string& s, unsigned char out[16]);
// True if ip is inside one of the networks (IPv4 addresses match IPv4 networks, IPv6 match IPv6).
bool inNetworks(const std::string& ip, const std::vector<IpNet>& nets);

// How the Bloom filter is reset between time windows.
// never/reset/rotate: our three modes; sliding: S slices, one per window (rotate is S = 2);
// stable: Stable Bloom filter (Deng and Rafiei 2006), forgets gradually instead of by window.
enum BloomMode { BLOOM_NEVER = 0, BLOOM_RESET = 1, BLOOM_ROTATE = 2, BLOOM_SLIDING = 3, BLOOM_STABLE = 4 };
// How the EXACT side forgets connections: never (the answer key), every window, or two tables taking turns.
enum ExactForget { EXACT_NEVER = 0, EXACT_WINDOW = 1, EXACT_ROTATE = 2 };
std::string exactForgetName(int mode);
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
    int bloomSlices = 4;                   // BLOOM_SLIDING: windows remembered
    int exactForget = EXACT_NEVER;         // exact side's forgetting (EXACT_NEVER = original behaviour)
    bool cmsConservative = false;          // conservative update for every Count-Min Sketch
    int candidates = 64;           // size of the approximate per-window candidate lists
    std::ostream* featuresOut = nullptr;   // if set, one feature row per device per window
    // Analyst filters (both off by default, so research results are unchanged):
    std::vector<IpNet> localNets;          // if not empty, only devices inside these networks can be alerted on
    long minFlows = 1;                     // a device needs at least this many flows in a window to be alerted on
    std::vector<std::string> allowList;    // known devices (servers, scanners we run) that are never alerted on
    // Experiment controls (defaults reproduce the original behaviour):
    unsigned int seed = 0;                 // hash seed for all sketches (repeated runs); 0 = original seeds
    double windowOffset = 0;               // shift window boundaries by this many seconds (0 to window length)
    std::vector<IpNet> truthNets;          // if set, labels outside these networks count as background (not scored)
    bool featuresLabeledOnly = false;      // features output: skip unlabeled (background) device-windows
    bool keepHistory = true;               // false for live monitoring: forget each window's alerts after the hook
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
    // What the device did in the window, from the same side (exact tables or sketches) that raised the alert.
    long long flows = 0, newConnections = 0, ports = 0, bytes = 0;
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
    long outOfOrder = 0;                // records with a timestamp earlier than one already seen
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
    double latestTime = 0;
    ExactTable allowed;
    long windowIndex = 0;
    long windowFlows = 0, windowAttackFlows = 0;
    // exact side
    ExactTable devices, pairs, winNew, winFlows, winBytes, winPorts, winPortCount;
    // approximate side
    CountMinSketch cmsDevices, cmsWinNew, cmsWinFlows, cmsWinBytes, cmsWinPorts;
    ApproxTopK topDevices, candNew, candFlows;
    BloomFilter bloomA, bloomB, bloomPorts;
    std::vector<BloomFilter> slices;       // BLOOM_SLIDING
    size_t sliceCur = 0;
    StableBloom stable;                    // BLOOM_STABLE
    ExactTable pairsPrev;                  // EXACT_ROTATE
    BloomFilter* bloomCur = nullptr;
    BloomFilter* bloomPrev = nullptr;
    // Live hook: called when a window closes, before its per-window tables are cleared.
    // exactFrom / approxFrom index the first alert of this window in r.exactAlerts / r.approxAlerts.
    std::function<void(const Engine&, size_t exactFrom, size_t approxFrom)> onWindow;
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

// Share of the sketch side's "seen connection" structure that is in use (bits set or non-zero cells).
double currentBloomFill(const Engine& e);
// Memory of the sketch side's connection filter (Bloom, sliding slices or Stable Bloom), in bytes.
size_t connectionFilterBytes(const Engine& e);

class TrafficSource;
// Streams any traffic source (replay, follow, stdin) through an engine that the caller set up.
// Returns the number of records processed.
long runSource(Engine& e, TrafficSource& src);

#endif
