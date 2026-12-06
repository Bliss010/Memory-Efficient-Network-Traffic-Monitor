// Streaming Network Traffic Monitor
//   monitor                      -> menu-driven program
//   monitor run FILE [options]   -> one run, prints a summary, saves dashboard JSON
//   monitor bench F1 F2 F3 [opts]-> experiments for the report (memory sweep, timing)
//   monitor sweep FILE [opts]    -> tries several thresholds (exact side) to pick settings
//   monitor features FILE --out F.csv [opts] -> per-device, per-window features (exact + sketch)
//   monitor train F.csv [F2.csv] --side exact|approx --out tree.txt [--depth N --weight W --threshold T]
//   monitor test F.csv --model tree.txt      -> precision, recall, F1, hosts caught
//   monitor mlsweep TEST.csv TRAIN.csv [...] -> detection vs. sketch memory (16 KB to 4 MB)
//   monitor stream FILE [--source replay|follow] [--format auto|csv|zeek|tshark|nfdump] [--speed X]
//   tshark ... | monitor stream --source stdin --format tshark   -> live console monitor
//   monitor loso S1.csv S2.csv ... [--mems ...] [--blooms ...] [--seeds N] [--offsets ...] [--truth-net NET]
//                                             -> leave-one-scenario-out, mean F1 with 95% CI over repeated runs
//   monitor crosstest TRAIN... --test T1.csv,T2.csv [--test-truth-net NET] -> train on one set, test on another
//   R3 options: --bloom sliding|stable (--slices N), --exact-forget never|window|rotate, --cms standard|conservative
//   Experiment controls: --seed N (hash seed, 0 = original), --offset S (window shift), --truth-net 147.32.0.0/16
//   Analyst filters: --local-net 147.32.0.0/16[,10.0.0.0/8] --min-flows 3 --allow 1.2.3.4,5.6.7.8 (or --allow @file)
//   Out-of-order capture timestamps: --reorder 100000 (min-heap reorder buffer)
// Options: --mem KB --scan N --flood N --window SEC --bloom never|reset|rotate --k N --runs N --out PATH
//          --model-exact tree_exact.txt --model-approx tree_approx.txt  (run: alerts from decision trees)
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <map>
#include <sstream>
#include <memory>
#include <cstdio>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>
#include "engine.h"
#include "traffic_source.h"
#include "export.h"
#include "decision_tree.h"
#include "exact_table.h"

// ---------- reading user input safely ----------
static bool readLong(std::istream& in, std::ostream& out, const std::string& name, long lo, long hi, long& value) {
    out << "Enter " << name << " (" << lo << "-" << hi << "): ";
    std::string line;
    if (!std::getline(in, line)) return false;
    try {
        size_t used = 0;
        long v = std::stol(line, &used);
        if (used != line.size() || v < lo || v > hi) throw 1;
        value = v;
        out << name << " set to " << value << ".\n";
        return true;
    } catch (...) {
        out << "Invalid " << name << ". Keeping " << value << ".\n";
        return false;
    }
}

static std::string baseName(const std::string& path) {
    size_t slash = path.find_last_of("/\\");
    std::string name = slash == std::string::npos ? path : path.substr(slash + 1);
    size_t dot = name.find_last_of('.');
    return dot == std::string::npos ? name : name.substr(0, dot);
}

static int parseBloom(const std::string& v) {
    if (v == "never") return BLOOM_NEVER;
    if (v == "reset") return BLOOM_RESET;
    if (v == "rotate") return BLOOM_ROTATE;
    if (v == "sliding") return BLOOM_SLIDING;
    if (v == "stable") return BLOOM_STABLE;
    return -1;
}

// ---------- options for the command-line modes ----------
static std::string optSide = "exact", optModel;
static int optDepth = 6;
static double optWeight = 10;
static float optThreshold = -1;   // -1 = keep the model's own setting
static std::string optMems = "16,64,256,1024,4096", optBlooms = "rotate,never,reset", optOffsets = "0";
static int optSeeds = 1;
static bool optResume = false;
static std::string optTestFiles, optTestTruthNet;
static std::string optModelExact, optModelApprox;
static std::string optSource = "replay", optFormat = "auto";
static double optSpeed = 0;
static bool optFromEnd = false;
static long optReorder = 0;

static bool parseOptions(int argc, char** argv, int start, EngineSettings& s, std::vector<std::string>& files,
                         int& runs, std::string& outPath) {
    for (int i = start; i < argc; i++) {
        std::string a = argv[i];
        auto next = [&](std::string& v) { if (i + 1 >= argc) return false; v = argv[++i]; return true; };
        std::string v;
        try {
            if (a == "--mem" && next(v)) s.memoryKB = std::stol(v);
            else if (a == "--scan" && next(v)) s.scanThreshold = std::stol(v);
            else if (a == "--flood" && next(v)) s.floodThreshold = std::stol(v);
            else if (a == "--window" && next(v)) s.windowSeconds = std::stod(v);
            else if (a == "--k" && next(v)) s.k = std::stoi(v);
            else if (a == "--runs" && next(v)) runs = std::stoi(v);
            else if (a == "--out" && next(v)) outPath = v;
            else if (a == "--side" && next(v)) optSide = v;
            else if (a == "--model" && next(v)) optModel = v;
            else if (a == "--model-exact" && next(v)) optModelExact = v;
            else if (a == "--source" && next(v)) optSource = v;
            else if (a == "--format" && next(v)) optFormat = v;
            else if (a == "--speed" && next(v)) optSpeed = std::stod(v);
            else if (a == "--from-end") optFromEnd = true;
            else if (a == "--local-net" && next(v)) { if (!parseIpNets(v, s.localNets)) return false; }
            else if (a == "--min-flows" && next(v)) s.minFlows = std::stol(v);
            else if (a == "--reorder" && next(v)) optReorder = std::stol(v);
            else if (a == "--allow" && next(v)) {
                if (!v.empty() && v[0] == '@') {                 // @file: one IP per line
                    std::ifstream af(v.substr(1));
                    if (!af) return false;
                    std::string ip;
                    while (std::getline(af, ip)) {
                        if (!ip.empty() && ip.back() == '\r') ip.pop_back();
                        if (!ip.empty() && ip[0] != '#') s.allowList.push_back(ip);
                    }
                } else {
                    size_t st = 0;
                    while (st <= v.size()) {
                        size_t cm = v.find(',', st);
                        std::string ip = v.substr(st, cm == std::string::npos ? std::string::npos : cm - st);
                        if (!ip.empty()) s.allowList.push_back(ip);
                        if (cm == std::string::npos) break;
                        st = cm + 1;
                    }
                }
            }
            else if (a == "--model-approx" && next(v)) optModelApprox = v;
            else if (a == "--depth" && next(v)) optDepth = std::stoi(v);
            else if (a == "--weight" && next(v)) optWeight = std::stod(v);
            else if (a == "--seed" && next(v)) s.seed = static_cast<unsigned int>(std::stoul(v));
            else if (a == "--offset" && next(v)) s.windowOffset = std::stod(v);
            else if (a == "--truth-net" && next(v)) { if (!parseIpNets(v, s.truthNets)) return false; }
            else if (a == "--mems" && next(v)) optMems = v;
            else if (a == "--blooms" && next(v)) optBlooms = v;
            else if (a == "--seeds" && next(v)) optSeeds = std::stoi(v);
            else if (a == "--offsets" && next(v)) optOffsets = v;
            else if (a == "--resume") optResume = true;
            else if (a == "--slices" && next(v)) { s.bloomSlices = std::stoi(v); if (s.bloomSlices < 2) return false; }
            else if (a == "--exact-forget" && next(v)) {
                if (v == "never") s.exactForget = EXACT_NEVER;
                else if (v == "window") s.exactForget = EXACT_WINDOW;
                else if (v == "rotate") s.exactForget = EXACT_ROTATE;
                else return false;
            }
            else if (a == "--cms" && next(v)) {
                if (v == "standard") s.cmsConservative = false;
                else if (v == "conservative") s.cmsConservative = true;
                else return false;
            }
            else if (a == "--test" && next(v)) optTestFiles = v;
            else if (a == "--test-truth-net" && next(v)) optTestTruthNet = v;
            else if (a == "--threshold" && next(v)) optThreshold = std::stof(v);
            else if (a == "--bloom" && next(v)) { s.bloomMode = parseBloom(v); if (s.bloomMode < 0) return false; }
            else if (a.rfind("--", 0) == 0) return false;
            else files.push_back(a);
        } catch (...) { return false; }
    }
    return true;
}

// ---------- monitor run ----------
static int commandRun(EngineSettings s, const std::vector<std::string>& files, std::string outPath) {
    if (files.size() != 1) { std::cerr << "Usage: monitor run FILE [options]\n"; return 1; }
    DecisionTree treeE, treeA;
    if (!optModelExact.empty()) {
        if (!loadTree(treeE, optModelExact) || treeE.side != "exact") { std::cerr << "Could not read exact model " << optModelExact << "\n"; return 1; }
        s.treeExact = &treeE;
    }
    if (!optModelApprox.empty()) {
        if (!loadTree(treeA, optModelApprox) || treeA.side != "approx") { std::cerr << "Could not read approx model " << optModelApprox << "\n"; return 1; }
        s.treeApprox = &treeA;
    }
    EngineResults r;
    long bad = 0;
    std::string error;
    std::cout << "Processing " << files[0] << " ...\n";
    if (!runFile(files[0], s, r, bad, error)) { std::cerr << error << "\n"; return 1; }
    std::cout << "Skipped bad lines: " << bad << "\n";
    printSummary(std::cout, s, r);
    if (outPath.empty()) outPath = "results/dashboard_" + baseName(files[0]) + ".json";
    if (saveDashboardJson(outPath, baseName(files[0]), s, r, std::cerr)) std::cout << "\nSaved " << outPath << "\n";
    return 0;
}

// ---------- monitor bench ----------
static double average(const std::vector<double>& v) { double s = 0; for (double x : v) s += x; return v.empty() ? 0 : s / v.size(); }
static double stdev(const std::vector<double>& v) {
    double m = average(v), s = 0;
    for (double x : v) s += (x - m) * (x - m);
    return v.size() > 1 ? std::sqrt(s / (v.size() - 1)) : 0;
}

static std::string joinNames(const std::vector<std::string>& files, size_t from) {
    std::string out;
    for (size_t i = from; i < files.size(); i++) out += (i > from ? "_" : "") + baseName(files[i]);
    return out;
}

static int commandBench(EngineSettings base, const std::vector<std::string>& files, int runs, std::string outPath) {
    if (files.empty()) { std::cerr << "Usage: monitor bench FILE1 FILE2 FILE3 [options]\n"; return 1; }
    const long memories[] = {16, 32, 64, 128, 256, 512, 1024};
    const int modes[] = {BLOOM_NEVER, BLOOM_RESET, BLOOM_ROTATE, BLOOM_SLIDING, BLOOM_STABLE};   // R3: sliding + Stable Bloom
    if (outPath.empty()) outPath = "results/benchmark_" + joinNames(files, 0) + ".csv";
    std::string jsonPath = outPath.substr(0, outPath.size() >= 4 && outPath.substr(outPath.size() - 4) == ".csv" ? outPath.size() - 4 : outPath.size()) + ".json";
    std::ofstream csv(outPath);
    std::ofstream json(jsonPath);
    if (!csv || !json) { std::cerr << "Could not write to results/ (does the folder exist?)\n"; return 1; }
    csv << "dataset,records,memory_kb,bloom_mode,exact_ns_per_record,exact_ns_sd,approx_ns_per_record,approx_ns_sd,"
           "exact_bytes,approx_bytes,cms_are,cms_weighted_error,cms_max_overcount,cms_undercounts,topk_matches,bloom_missed_pct,"
           "exact_precision,exact_recall,exact_f1,exact_hosts_caught,approx_precision,approx_recall,approx_f1,"
           "approx_hosts_caught,approx_false_hosts,total_attackers\n";
    json << "{\"settings\":{\"scanThreshold\":" << base.scanThreshold << ",\"floodThreshold\":" << base.floodThreshold
         << ",\"windowSeconds\":" << base.windowSeconds << ",\"runs\":" << runs << "},\"rows\":[";
    bool firstRow = true;

    for (const std::string& file : files) {
        std::vector<Record> recs;
        long bad = 0;
        std::cout << "\nLoading " << file << " ... " << std::flush;
        if (!loadRecords(file, recs, bad) || recs.empty()) { std::cerr << "cannot read " << file << "\n"; continue; }
        std::cout << recs.size() << " records\n";
        std::string name = baseName(file);

        // Exact timing (same for every memory budget)
        EngineSettings ex = base; ex.runApprox = false; ex.evaluate = false;
        std::vector<double> exactNs;
        for (int i = 0; i < runs; i++) { EngineResults r; runRecords(recs, ex, r); exactNs.push_back(r.seconds * 1e9 / recs.size()); }
        std::cout << "  exact: " << std::fixed << std::setprecision(1) << average(exactNs) << " ns/record\n";

        for (long mem : memories) {
            EngineSettings ap = base; ap.runExact = false; ap.evaluate = false; ap.memoryKB = mem; ap.bloomMode = BLOOM_ROTATE;
            std::vector<double> approxNs;
            for (int i = 0; i < runs; i++) { EngineResults r; runRecords(recs, ap, r); approxNs.push_back(r.seconds * 1e9 / recs.size()); }

            for (int mode : modes) {
                EngineSettings both = base; both.memoryKB = mem; both.bloomMode = mode;
                EngineResults r;
                runRecords(recs, both, r);
                double missed = r.trulyNewConnections ? 100.0 * r.bloomMissedNew / r.trulyNewConnections : 0;
                csv << name << "," << recs.size() << "," << mem << "," << bloomModeName(mode) << ","
                    << average(exactNs) << "," << stdev(exactNs) << "," << average(approxNs) << "," << stdev(approxNs) << ","
                    << r.exactPeakBytes << "," << r.approxBytes << "," << r.cmsAverageRelativeError << "," << r.cmsWeightedError << "," << r.cmsMaxOvercount << ","
                    << r.cmsUndercounts << "," << r.topkMatches << "," << missed << ","
                    << r.exact.precision() << "," << r.exact.recall() << "," << r.exact.f1() << "," << r.exact.hostsCaught << ","
                    << r.approx.precision() << "," << r.approx.recall() << "," << r.approx.f1() << "," << r.approx.hostsCaught << ","
                    << r.approx.falseHosts << "," << r.totalAttackers << "\n";
                json << (firstRow ? "" : ",") << "{\"dataset\":\"" << name << "\",\"records\":" << recs.size() << ",\"memoryKB\":" << mem
                     << ",\"bloomMode\":\"" << bloomModeName(mode) << "\",\"exactNs\":" << average(exactNs) << ",\"approxNs\":" << average(approxNs)
                     << ",\"exactBytes\":" << r.exactPeakBytes << ",\"approxBytes\":" << r.approxBytes << ",\"cmsARE\":" << r.cmsAverageRelativeError << ",\"cmsWeightedError\":" << r.cmsWeightedError
                     << ",\"bloomMissedPct\":" << missed << ",\"topkMatches\":" << r.topkMatches
                     << ",\"exactF1\":" << r.exact.f1() << ",\"exactRecall\":" << r.exact.recall() << ",\"exactPrecision\":" << r.exact.precision()
                     << ",\"approxF1\":" << r.approx.f1() << ",\"approxRecall\":" << r.approx.recall() << ",\"approxPrecision\":" << r.approx.precision()
                     << ",\"approxHostsCaught\":" << r.approx.hostsCaught << ",\"totalAttackers\":" << r.totalAttackers << "}";
                firstRow = false;
                if (mode == BLOOM_ROTATE)
                    std::cout << "  " << std::setw(5) << mem << " KB: approx " << std::setprecision(1) << average(approxNs)
                              << " ns/record, threshold F1 exact " << std::setprecision(3) << r.exact.f1() << " vs approx " << r.approx.f1()
                              << ", Bloom missed " << std::setprecision(2) << missed << "%, CMS weighted error " << std::setprecision(2)
                              << 100 * r.cmsWeightedError << "%\n";
            }
        }
    }
    json << "]}\n";
    std::cout << "\nSaved " << outPath << " and " << jsonPath << "\n";
    return 0;
}

// ---------- monitor sweep (pick thresholds on one file) ----------
static int commandSweep(EngineSettings base, const std::vector<std::string>& files) {
    if (files.size() != 1) { std::cerr << "Usage: monitor sweep FILE\n"; return 1; }
    std::vector<Record> recs;
    long bad = 0;
    if (!loadRecords(files[0], recs, bad) || recs.empty()) { std::cerr << "cannot read " << files[0] << "\n"; return 1; }
    const long scans[] = {25, 50, 100, 200, 400};
    const long floods[] = {500, 1000, 2000, 5000, 10000};
    std::cout << "Exact-side F1 for each threshold pair (" << recs.size() << " records, window " << base.windowSeconds << " s)\n";
    std::cout << "scan\\flood";
    for (long f : floods) std::cout << std::setw(9) << f;
    std::cout << "\n";
    for (long sc : scans) {
        std::cout << std::setw(10) << sc;
        for (long f : floods) {
            EngineSettings s = base; s.runApprox = false; s.scanThreshold = sc; s.floodThreshold = f;
            EngineResults r;
            runRecords(recs, s, r);
            std::cout << std::setw(9) << std::fixed << std::setprecision(3) << r.exact.f1();
        }
        std::cout << "\n";
    }
    return 0;
}


// ---------- monitor features ----------
static int commandFeatures(EngineSettings s, const std::vector<std::string>& files, std::string outPath) {
    if (files.size() != 1) { std::cerr << "Usage: monitor features FILE --out results/features_NAME.csv\n"; return 1; }
    if (outPath.empty()) outPath = "results/features_" + baseName(files[0]) + ".csv";
    std::ofstream out(outPath);
    if (!out) { std::cerr << "Could not write " << outPath << "\n"; return 1; }
    out << "window,ip,label,exact_flows,exact_new,exact_bytes,exact_ports,approx_flows,approx_new,approx_bytes,approx_ports\n";
    s.featuresOut = &out;
    EngineResults r;
    long bad = 0;
    std::string error;
    std::cout << "Making features from " << files[0] << " (window " << s.windowSeconds << " s, sketch memory "
              << s.memoryKB << " KB) ...\n";
    if (!runFile(files[0], s, r, bad, error)) { std::cerr << error << "\n"; return 1; }
    std::cout << "Done: " << r.windows << " windows, " << r.totalAttackers << " infected hosts. Saved " << outPath << "\n";
    return 0;
}

// ---------- monitor train / test ----------
static void scoreTree(const DecisionTree& tree, const std::vector<Sample>& data) {
    long tp = 0, fp = 0, fn = 0, tn = 0;
    ExactTable attackers, flagged, caught, falseHosts;
    tableInit(attackers, 1024); tableInit(flagged, 1024); tableInit(caught, 1024); tableInit(falseHosts, 1024);
    for (const Sample& s : data) {
        int p = predict(tree, s);
        if (s.label) hashUpdate(attackers, s.ip);
        if (p && s.label) { tp++; hashUpdate(caught, s.ip); }
        else if (p && !s.label) { fp++; hashUpdate(flagged, s.ip); }
        else if (!p && s.label) fn++;
        else tn++;
    }
    tableForEach(flagged, [&](const std::string& ip, long) { if (hashCount(attackers, ip) == 0) hashUpdate(falseHosts, ip); });
    double precision = tp + fp ? double(tp) / (tp + fp) : 0, recall = tp + fn ? double(tp) / (tp + fn) : 0;
    double f1 = precision + recall ? 2 * precision * recall / (precision + recall) : 0;
    double fpr = fp + tn ? double(fp) / (fp + tn) : 0;
    std::cout << std::fixed << std::setprecision(3)
              << "Device-windows: " << data.size() << "  (attack " << tp + fn << ")\n"
              << "precision " << precision << "  recall " << recall << "  F1 " << f1 << "  FPR " << fpr
              << "  FNR " << (tp + fn ? double(fn) / (tp + fn) : 0) << "\n"
              << "infected hosts caught " << caught.size << "/" << attackers.size
              << "   normal hosts wrongly flagged " << falseHosts.size << "\n";
    tableFree(attackers); tableFree(flagged); tableFree(caught); tableFree(falseHosts);
}

static int commandTrain(const std::vector<std::string>& files, const std::string& side, int depth, std::string outPath) {
    if (files.empty()) { std::cerr << "Usage: monitor train FEATURES.csv [MORE.csv ...] --side exact|approx --out tree.txt\n"; return 1; }
    std::vector<Sample> data;
    std::string error;
    for (const std::string& f : files)
        if (!loadSamples(f, side, data, error)) { std::cerr << error << "\n"; return 1; }
    DecisionTree tree;
    tree.side = side;
    tree.maxDepth = depth;
    tree.maxWeight = optWeight;
    if (optThreshold >= 0) tree.decision = optThreshold;
    std::cout << "Training on " << data.size() << " verified device-windows (" << side << " features, attack weight "
              << tree.maxWeight << ", alert threshold " << tree.decision << ") ...\n";
    trainTree(tree, data);
    if (outPath.empty()) outPath = "results/tree_" + side + ".txt";
    if (!saveTree(tree, outPath)) { std::cerr << "Could not write " << outPath << "\n"; return 1; }
    std::cout << "Tree has " << tree.nodes.size() << " nodes. Saved " << outPath << "\n\nRules:\n";
    printRules(tree, std::cout);
    std::cout << "\nOn the training data:\n";
    scoreTree(tree, data);
    return 0;
}

static int commandTest(const std::vector<std::string>& files, const std::string& modelPath) {
    if (files.size() != 1 || modelPath.empty()) { std::cerr << "Usage: monitor test FEATURES.csv --model tree.txt\n"; return 1; }
    DecisionTree tree;
    if (!loadTree(tree, modelPath)) { std::cerr << "Could not read model " << modelPath << "\n"; return 1; }
    if (optThreshold >= 0) tree.decision = optThreshold;
    std::vector<Sample> data;
    std::string error;
    if (!loadSamples(files[0], tree.side, data, error)) { std::cerr << error << "\n"; return 1; }
    std::cout << "Testing " << modelPath << " (" << tree.side << " features) on " << files[0] << "\n";
    scoreTree(tree, data);
    return 0;
}


// ---------- monitor mlsweep: detection vs. sketch memory (the main experiment) ----------
struct TreeScore { double precision, recall, f1, fpr; long hostsCaught, hostsTotal, falseHosts; };

static TreeScore scoreOnly(const DecisionTree& tree, const std::vector<Sample>& data) {
    long tp = 0, fp = 0, fn = 0, tn = 0;
    ExactTable attackers, caught, flagged;
    tableInit(attackers, 256); tableInit(caught, 256); tableInit(flagged, 256);
    for (const Sample& s : data) {
        int p = predict(tree, s);
        if (s.label) hashUpdate(attackers, s.ip);
        if (p && s.label) { tp++; hashUpdate(caught, s.ip); }
        else if (p) { fp++; hashUpdate(flagged, s.ip); }
        else if (s.label) fn++;
        else tn++;
    }
    long falseHosts = 0;
    tableForEach(flagged, [&](const std::string& ip, long) { if (hashCount(attackers, ip) == 0) falseHosts++; });
    TreeScore t;
    t.precision = tp + fp ? double(tp) / (tp + fp) : 0;
    t.recall = tp + fn ? double(tp) / (tp + fn) : 0;
    t.f1 = t.precision + t.recall ? 2 * t.precision * t.recall / (t.precision + t.recall) : 0;
    t.fpr = fp + tn ? double(fp) / (fp + tn) : 0;
    t.hostsCaught = static_cast<long>(caught.size);
    t.hostsTotal = static_cast<long>(attackers.size);
    t.falseHosts = falseHosts;
    tableFree(attackers); tableFree(caught); tableFree(flagged);
    return t;
}

static bool makeFeatureFile(const std::string& data, const std::string& out, EngineSettings s) {
    std::ofstream o(out);
    if (!o) return false;
    o << "window,ip,label,exact_flows,exact_new,exact_bytes,exact_ports,approx_flows,approx_new,approx_bytes,approx_ports\n";
    s.featuresOut = &o;
    EngineResults r;
    long bad = 0;
    std::string err;
    return runFile(data, s, r, bad, err);
}

// Usage: monitor mlsweep TEST.csv TRAIN1.csv [TRAIN2.csv ...] [--window 10]
// The first file is the test scenario; the rest are training scenarios.
static int commandMlSweep(EngineSettings base, const std::vector<std::string>& files, std::string outPath) {
    if (files.size() < 2) { std::cerr << "Usage: monitor mlsweep TEST.csv TRAIN.csv [MORE_TRAIN.csv ...]\n"; return 1; }
    const long memories[] = {16, 64, 256, 1024, 4096};
    if (outPath.empty())
        outPath = "results/mlsweep_test-" + baseName(files[0]) + "_train-" + joinNames(files, 1) + "_" + bloomModeName(base.bloomMode) + ".csv";
    std::ofstream csv(outPath);
    if (!csv) { std::cerr << "Could not write " << outPath << "\n"; return 1; }
    csv << "test,memory_kb,side,precision,recall,f1,fpr,hosts_caught,hosts_total,false_hosts,sketch_bytes\n";
    std::string testName = baseName(files[0]);
    std::cout << "Test: " << files[0] << "   Train:";
    for (size_t i = 1; i < files.size(); i++) std::cout << " " << files[i];
    std::cout << "   window " << base.windowSeconds << " s\n\n";
    std::cout << " memory   side     precision  recall    F1     FPR   hosts caught  false hosts\n";
    bool exactDone = false;
    for (long mem : memories) {
        EngineSettings s = base;
        s.memoryKB = mem;
        std::vector<std::string> trainFeatures;
        for (size_t i = 1; i < files.size(); i++) {
            std::string f = "results/tmp_train_" + std::to_string(i) + ".csv";
            if (!makeFeatureFile(files[i], f, s)) { std::cerr << "Failed on " << files[i] << "\n"; return 1; }
            trainFeatures.push_back(f);
        }
        std::string testFeatures = "results/tmp_test.csv";
        if (!makeFeatureFile(files[0], testFeatures, s)) { std::cerr << "Failed on " << files[0] << "\n"; return 1; }

        for (const std::string& side : {std::string("exact"), std::string("approx")}) {
            if (side == "exact" && exactDone) continue;          // exact features do not depend on memory
            std::vector<Sample> train, test;
            std::string err;
            for (const std::string& f : trainFeatures) loadSamples(f, side, train, err);
            loadSamples(testFeatures, side, test, err);
            DecisionTree tree;
            tree.side = side;
            tree.maxDepth = optDepth;
            tree.maxWeight = optWeight;
            if (optThreshold >= 0) tree.decision = optThreshold;
            trainTree(tree, train);
            TreeScore t = scoreOnly(tree, test);
            Engine probe;
            engineBegin(probe, s);
            size_t sketchBytes = cmsMemoryBytes(probe.cmsDevices) + cmsMemoryBytes(probe.cmsWinNew) +
                                 cmsMemoryBytes(probe.cmsWinFlows) + cmsMemoryBytes(probe.cmsWinBytes) +
                                 cmsMemoryBytes(probe.cmsWinPorts) + bloomMemoryBytes(probe.bloomA) +
                                 bloomMemoryBytes(probe.bloomB) + bloomMemoryBytes(probe.bloomPorts);
            engineFree(probe);
            std::cout << std::setw(5) << (side == "exact" ? std::string("  -") : std::to_string(mem)) << (side == "exact" ? "   " : " KB")
                      << "  " << std::left << std::setw(7) << side << std::right << std::fixed << std::setprecision(3)
                      << std::setw(10) << t.precision << std::setw(9) << t.recall << std::setw(8) << t.f1
                      << std::setw(8) << t.fpr << std::setw(8) << t.hostsCaught << "/" << std::left << std::setw(5)
                      << t.hostsTotal << std::right << std::setw(10) << t.falseHosts << "\n";
            csv << testName << "," << (side == "exact" ? 0 : mem) << "," << side << "," << t.precision << "," << t.recall
                << "," << t.f1 << "," << t.fpr << "," << t.hostsCaught << "," << t.hostsTotal << "," << t.falseHosts
                << "," << (side == "exact" ? 0 : sketchBytes) << "\n";
            if (side == "exact") exactDone = true;
        }
    }
    std::remove("results/tmp_test.csv");
    for (size_t i = 1; i < files.size(); i++) std::remove(("results/tmp_train_" + std::to_string(i) + ".csv").c_str());
    std::cout << "\nSaved " << outPath << "\n";
    return 0;
}


// ---------- monitor stream: live console monitor ----------
static std::string clockTime(double ts, bool millis = false) {
    long t = static_cast<long>(ts);
    char buf[24];
    if (millis)
        std::snprintf(buf, sizeof(buf), "%02ld:%02ld:%02ld.%03ld", (t / 3600) % 24, (t / 60) % 60, t % 60,
                      static_cast<long>((ts - t) * 1000 + 0.5) % 1000);
    else
        std::snprintf(buf, sizeof(buf), "%02ld:%02ld:%02ld", (t / 3600) % 24, (t / 60) % 60, t % 60);
    return buf;
}

static int commandStream(EngineSettings s, const std::vector<std::string>& files) {
    LineFormat fmt;
    if (!parseFormat(optFormat, fmt)) { std::cerr << "Unknown --format (use auto, csv, zeek, tshark, nfdump)\n"; return 1; }
    if (optSource != "stdin" && files.size() != 1) {
        std::cerr << "Usage: monitor stream FILE [--source replay|follow] [--format F] [--speed X]\n"
                     "       tshark ... | monitor stream --source stdin --format tshark\n";
        return 1;
    }
    DecisionTree treeE, treeA;
    if (!optModelExact.empty()) {
        if (!loadTree(treeE, optModelExact) || treeE.side != "exact") { std::cerr << "Could not read exact model " << optModelExact << "\n"; return 1; }
        s.treeExact = &treeE;
    }
    if (!optModelApprox.empty()) {
        if (!loadTree(treeA, optModelApprox) || treeA.side != "approx") { std::cerr << "Could not read approx model " << optModelApprox << "\n"; return 1; }
        s.treeApprox = &treeA;
    }
    std::unique_ptr<TrafficSource> src;
    if (optSource == "replay") {
        auto r = std::make_unique<ReplaySource>(files[0], fmt, optSpeed);
        if (!r->ok()) { std::cerr << "File not found: " << files[0] << "\n"; return 1; }
        src = std::move(r);
    } else if (optSource == "follow") {
        auto r = std::make_unique<FollowSource>(files[0], fmt, nullptr, !optFromEnd);
        if (!r->ok()) { std::cerr << "File not found: " << files[0] << "\n"; return 1; }
        src = std::move(r);
    } else if (optSource == "stdin") {
        src = std::make_unique<StreamSource>(std::cin, fmt);
    } else { std::cerr << "Unknown --source (use replay, follow, stdin)\n"; return 1; }

    std::unique_ptr<ReorderSource> reorder;
    TrafficSource* feed = src.get();
    if (optReorder > 1) { reorder = std::make_unique<ReorderSource>(*src, static_cast<size_t>(optReorder)); feed = reorder.get(); }

    s.keepHistory = false;
    Engine e;
    if (!engineBegin(e, s)) { std::cerr << "Invalid settings\n"; return 1; }
    std::cout << "Live monitor: " << feed->describe() << ", window " << s.windowSeconds << " s, sketch memory "
              << s.memoryKB << " KB, alerts from " << (s.treeExact || s.treeApprox ? "decision trees" : "thresholds")
              << (s.localNets.empty() ? std::string("") : std::string(", alerts only inside the local network"))
              << (s.minFlows > 1 ? ", at least " + std::to_string(s.minFlows) + " flows per device" : std::string(""))
              << (s.allowList.empty() ? std::string("") : ", " + std::to_string(s.allowList.size()) + " allowed devices")
              << ". Ctrl+C to stop.\n\n";
    e.onWindow = [&](const Engine& en, size_t ef, size_t af) {
        const WindowSummary& w = en.r.windowList.back();
        std::cout << "[" << clockTime(w.start, en.s.windowSeconds < 1) << "] window " << w.index << ": " << w.flows << " flows";
        if (w.attackFlows) std::cout << " (" << w.attackFlows << " labeled attack)";
        std::cout << " | alerts exact " << (en.r.exactAlerts.size() - ef) << ", sketch " << (en.r.approxAlerts.size() - af);
        if (en.s.runApprox) {
            char fillText[16];
            std::snprintf(fillText, sizeof(fillText), "%.1f", 100 * w.bloomFill);
            std::cout << " | Bloom " << fillText << "% full";
        }
        std::cout << "\n";
        // Most important first: labeled infected hosts, then the largest values.
        std::vector<const Alert*> order;
        for (size_t i = af; i < en.r.approxAlerts.size(); i++) order.push_back(&en.r.approxAlerts[i]);
        std::sort(order.begin(), order.end(), [](const Alert* x, const Alert* y) {
            if (x->isAttacker != y->isAttacker) return x->isAttacker;
            return x->value > y->value;
        });
        int shown = 0;
        for (size_t i = 0; i < order.size() && shown < 5; i++, shown++) {
            const Alert& a = *order[i];
            std::cout << "    ALERT " << a.ip << "  (" << a.reason << ", " << a.value << ")"
                      << (a.isAttacker ? "  [labeled infected]" : "") << "\n";
        }
        if (en.r.approxAlerts.size() - af > 5) std::cout << "    ... and " << (en.r.approxAlerts.size() - af - 5) << " more\n";
        std::cout << std::flush;
    };
    long n = runSource(e, *feed);
    std::cout << "\nStream ended: " << n << " records, " << feed->badLines << " bad lines skipped, " << e.r.windows
              << " windows, " << e.r.outOfOrder << " records out of time order.\n";
    if (e.r.totalAttackers > 0)
        std::cout << "Infected hosts caught: exact " << e.r.exact.hostsCaught << "/" << e.r.totalAttackers
                  << ", sketch " << e.r.approx.hostsCaught << "/" << e.r.totalAttackers << "\n";
    engineFree(e);
    return 0;
}


// ---------- monitor loso: leave-one-scenario-out with repeated runs ----------
static std::vector<std::string> splitList(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) { if (c == ',') { if (!cur.empty()) out.push_back(cur); cur.clear(); } else cur += c; }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

// Two-sided 95% Student t critical value for n - 1 degrees of freedom (n samples).
static double tCritical95(int n) {
    static const double t[] = {0, 12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
                               2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086};
    int df = n - 1;
    if (df < 1) return 0;
    return df <= 20 ? t[df] : 1.96;
}

static void meanCI(const std::vector<double>& v, double& mean, double& half) {
    mean = 0; half = 0;
    if (v.empty()) return;
    for (double x : v) mean += x;
    mean /= v.size();
    if (v.size() < 2) return;
    double ss = 0;
    for (double x : v) ss += (x - mean) * (x - mean);
    double sd = std::sqrt(ss / (v.size() - 1));
    half = tCritical95(static_cast<int>(v.size())) * sd / std::sqrt(static_cast<double>(v.size()));
}

// Usage: monitor loso S1.csv S2.csv ... [--mems 16,64,256,1024,4096] [--blooms rotate,never,reset]
//                     [--seeds 3] [--offsets 0,5] [--truth-net 147.32.0.0/16] [--window 10] [--out FILE] [--resume]
// --resume keeps the runs already saved in FILE and continues with the rest (results are written after every run).
// For every scenario: train a tree on all the other scenarios, test it on this one. Repeated for every
// memory size, Bloom reset mode, hash seed and window offset. Prints the mean F1 over the test scenarios
// with a 95% confidence interval over the repeated runs, and the total infected hosts caught.
static int commandLoso(EngineSettings base, const std::vector<std::string>& files, std::string outPath) {
    if (files.size() < 3) { std::cerr << "Usage: monitor loso S1.csv S2.csv S3.csv ... (at least 3 scenarios)\n"; return 1; }
    std::vector<long> mems;
    for (const std::string& t : splitList(optMems)) mems.push_back(std::stol(t));
    std::vector<BloomMode> blooms;
    for (const std::string& t : splitList(optBlooms)) {
        int mode = parseBloom(t);
        if (mode < 0) { std::cerr << "Unknown Bloom mode " << t << " (never, reset, rotate, sliding, stable)\n"; return 1; }
        blooms.push_back(static_cast<BloomMode>(mode));
    }
    std::vector<double> offsets;
    for (const std::string& t : splitList(optOffsets)) offsets.push_back(std::stod(t));
    if (mems.empty() || blooms.empty() || offsets.empty() || optSeeds < 1) { std::cerr << "Empty --mems, --blooms, --offsets or --seeds\n"; return 1; }
    for (double o : offsets) if (o < 0 || o >= base.windowSeconds) { std::cerr << "Offsets must be from 0 to below the window length\n"; return 1; }

    if (outPath.empty()) outPath = "results/loso.csv";
    const size_t n = files.size();

    // --resume: keep the runs already saved in the output file (all n test scenarios present) and skip them.
    std::map<std::string, std::vector<TreeScore>> done;   // side|mem|bloom|seed|offset -> scores in file order
    std::map<std::string, std::vector<std::string>> doneLines;
    std::vector<std::string> groupOrder;
    std::string headerLine;
    bool appendMode = false;
    if (optResume) {
        std::ifstream old(outPath);
        std::string line;
        if (old && std::getline(old, line) && line.rfind("test,side,", 0) == 0) {
            headerLine = line;
            while (std::getline(old, line)) {
                std::vector<std::string> f;
                std::string cur;
                for (char c : line) { if (c == ',') { f.push_back(cur); cur.clear(); } else if (c != '\r') cur += c; }
                f.push_back(cur);
                if (f.size() < 15) continue;
                TreeScore t;
                t.precision = std::stod(f[6]); t.recall = std::stod(f[7]); t.f1 = std::stod(f[8]); t.fpr = std::stod(f[9]);
                t.hostsCaught = std::stol(f[10]); t.hostsTotal = std::stol(f[11]); t.falseHosts = std::stol(f[12]);
                std::ostringstream off;
                off << std::stod(f[5]);
                std::string key = f[1] + "|" + f[2] + "|" + f[3] + "|" + f[4] + "|" + off.str();
                if (!done.count(key)) groupOrder.push_back(key);
                done[key].push_back(t);
                doneLines[key].push_back(line);
            }
            appendMode = true;
        }
        old.close();
        // Keep only complete groups: a run stopped half-way is removed from the file and done again.
        size_t complete = 0, dropped = 0;
        if (appendMode) {
            std::ofstream clean(outPath, std::ios::trunc);
            clean << headerLine << "\n";
            for (const std::string& key : groupOrder) {
                if (done[key].size() > n) {           // leftovers of a stopped run before a complete copy: keep the complete copy
                    done[key].erase(done[key].begin(), done[key].end() - static_cast<long>(n));
                    doneLines[key].erase(doneLines[key].begin(), doneLines[key].end() - static_cast<long>(n));
                }
                if (done[key].size() == n) {
                    complete++;
                    for (const std::string& l : doneLines[key]) clean << l << "\n";
                } else {
                    dropped++;
                    done.erase(key);
                }
            }
        }
        std::cout << "Resuming: " << complete << " finished run group(s) found in " << outPath;
        if (dropped) std::cout << " (" << dropped << " unfinished run removed, it will be done again)";
        std::cout << "\n";
    }
    std::ofstream csv(outPath, appendMode ? std::ios::app : std::ios::trunc);
    if (!csv) { std::cerr << "Could not write " << outPath << "\n"; return 1; }
    if (!appendMode)
        csv << "test,side,memory_kb,bloom,seed,offset,precision,recall,f1,fpr,hosts_caught,hosts_total,false_hosts,train_samples,test_samples\n";
    auto finished = [&](const std::string& side, const std::string& mem, const std::string& bloom, unsigned seed, double offset,
                        std::vector<TreeScore>& scores) {
        std::ostringstream off;
        off << offset;
        auto it = done.find(side + "|" + mem + "|" + bloom + "|" + std::to_string(seed) + "|" + off.str());
        if (it == done.end() || it->second.size() != n) return false;
        scores = it->second;
        return true;
    };
    std::cout << "Leave-one-scenario-out over " << n << " scenarios, window " << base.windowSeconds << " s, "
              << optSeeds << " seed(s), " << offsets.size() << " offset(s)"
              << (base.truthNets.empty() ? "" : ", ground truth inside the labeled network") << "\n";

    // results[side|mem|bloom] -> list over runs (seed, offset) of: macro F1 over tests, hosts caught, hosts total
    struct Agg { std::vector<double> macroF1; long caught = 0, total = 0; std::vector<double> worst; };
    std::map<std::string, Agg> agg;
    std::vector<std::string> order;
    auto addRun = [&](const std::string& key, const std::vector<TreeScore>& scores) {
        if (!agg.count(key)) order.push_back(key);
        Agg& a = agg[key];
        double sum = 0, worst = 1;
        for (const TreeScore& t : scores) { sum += t.f1; a.caught += t.hostsCaught; a.total += t.hostsTotal; if (t.f1 < worst) worst = t.f1; }
        a.macroF1.push_back(sum / scores.size());
        a.worst.push_back(worst);
    };
    auto trainAndTest = [&](const std::vector<std::vector<Sample>>& per, const std::string& side, std::vector<TreeScore>& out,
                            const std::string& memText, const std::string& bloomText, unsigned seed, double offset) {
        out.clear();
        for (size_t i = 0; i < n; i++) {
            std::vector<Sample> train;
            for (size_t j = 0; j < n; j++) if (j != i) train.insert(train.end(), per[j].begin(), per[j].end());
            DecisionTree tree;
            tree.side = side; tree.maxDepth = optDepth; tree.maxWeight = optWeight;
            if (optThreshold >= 0) tree.decision = optThreshold;
            trainTree(tree, train);
            TreeScore t = scoreOnly(tree, per[i]);
            out.push_back(t);
            csv << baseName(files[i]) << "," << side << "," << memText << "," << bloomText << "," << seed << "," << offset << ","
                << t.precision << "," << t.recall << "," << t.f1 << "," << t.fpr << "," << t.hostsCaught << "," << t.hostsTotal << ","
                << t.falseHosts << "," << train.size() << "," << per[i].size() << "\n";
        }
    };

    int runs = 0, totalRuns = optSeeds * static_cast<int>(offsets.size()) * static_cast<int>(mems.size() * blooms.size());
    for (int seedIndex = 0; seedIndex < optSeeds; seedIndex++) {
        unsigned seed = base.seed + static_cast<unsigned>(seedIndex);
        for (double offset : offsets) {
            bool exactDone = false;
            for (BloomMode bloom : blooms) {
                for (long mem : mems) {
                    EngineSettings s = base;
                    s.memoryKB = mem; s.bloomMode = bloom; s.seed = seed; s.windowOffset = offset;
                    s.featuresLabeledOnly = true;
                    std::vector<TreeScore> saved;
                    if (!exactDone && finished("exact", "0", base.exactForget == EXACT_NEVER ? "-" : exactForgetName(base.exactForget), seed, offset, saved)) { addRun("exact|-|-", saved); exactDone = true; }
                    if (exactDone && finished("approx", std::to_string(mem), bloomModeName(bloom), seed, offset, saved)) {
                        addRun("approx|" + std::to_string(mem) + "|" + bloomModeName(bloom), saved);
                        runs++;
                        std::cout << "  run " << runs << "/" << totalRuns << ": already saved, skipped\n";
                        continue;
                    }
                    std::vector<std::vector<Sample>> approx(n), exact(n);
                    for (size_t i = 0; i < n; i++) {
                        std::string f = "results/tmp_loso_" + std::to_string(i) + ".csv";
                        if (!makeFeatureFile(files[i], f, s)) { std::cerr << "Failed on " << files[i] << "\n"; return 1; }
                        std::string err;
                        loadSamples(f, "approx", approx[i], err);
                        if (!exactDone) loadSamples(f, "exact", exact[i], err);
                        std::remove(f.c_str());
                    }
                    std::vector<TreeScore> scores;
                    if (!exactDone) {             // exact features do not depend on memory, Bloom mode or seed
                        trainAndTest(exact, "exact", scores, "0", base.exactForget == EXACT_NEVER ? "-" : exactForgetName(base.exactForget), seed, offset);
                        addRun("exact|-|-", scores);
                        exactDone = true;
                    }
                    trainAndTest(approx, "approx", scores, std::to_string(mem), bloomModeName(bloom), seed, offset);
                    addRun("approx|" + std::to_string(mem) + "|" + bloomModeName(bloom), scores);
                    csv.flush();
                    runs++;
                    std::cout << "  run " << runs << "/" << totalRuns << ": seed " << seed << ", offset " << offset << " s, "
                              << bloomModeName(bloom) << ", " << mem << " KB done\n" << std::flush;
                }
            }
        }
    }

    std::cout << "\n side    memory   Bloom     mean F1 over scenarios (95% CI)   worst scenario F1   infected hosts caught\n";
    for (const std::string& key : order) {
        const Agg& a = agg[key];
        std::vector<std::string> parts = splitList(std::string(key).replace(key.find('|'), 1, ",").replace(key.rfind('|'), 1, ","));
        double mean, half, wmean, whalf;
        meanCI(a.macroF1, mean, half);
        meanCI(a.worst, wmean, whalf);
        std::cout << " " << std::left << std::setw(7) << parts[0] << std::right << std::setw(6)
                  << (parts[1] == "-" ? std::string("-") : parts[1] + " KB") << "   " << std::left << std::setw(8) << parts[2] << std::right
                  << std::fixed << std::setprecision(3) << std::setw(10) << mean;
        if (a.macroF1.size() > 1) std::cout << " +/- " << std::setw(5) << half; else std::cout << "          ";
        std::cout << std::setw(22) << wmean << std::setw(15) << a.caught << "/" << a.total << "\n";
    }
    std::cout << "\nOne row per test scenario and run saved in " << outPath << "\n";
    return 0;
}


// ---------- monitor crosstest: train on one set of captures, test on another ----------
// Usage: monitor crosstest TRAIN1.csv TRAIN2.csv ... --test T1.csv,T2.csv,... [--truth-net NET] [--test-truth-net NET]
//        [--mems ...] [--blooms ...] [--seeds N] [--window S] [--out FILE] [--resume]
// One tree per setting is trained on all training captures and tested on every test capture
// (for example CTU-13 2011 -> CTU-SME-11 2023). Same output columns as loso, so analyze_loso.py works on it.
static int commandCrosstest(EngineSettings base, const std::vector<std::string>& train, std::string outPath) {
    std::vector<std::string> test = splitList(optTestFiles);
    if (train.empty() || test.empty()) {
        std::cerr << "Usage: monitor crosstest TRAIN1.csv ... --test T1.csv,T2.csv,... (see the README)\n";
        return 1;
    }
    std::vector<IpNet> trainNets = base.truthNets, testNets;
    if (!optTestTruthNet.empty() && !parseIpNets(optTestTruthNet, testNets)) { std::cerr << "Bad --test-truth-net\n"; return 1; }
    if (optTestTruthNet.empty()) testNets = trainNets;
    std::vector<long> mems;
    for (const std::string& t : splitList(optMems)) mems.push_back(std::stol(t));
    std::vector<BloomMode> blooms;
    for (const std::string& t : splitList(optBlooms)) {
        int mode = parseBloom(t);
        if (mode < 0) { std::cerr << "Unknown Bloom mode " << t << " (never, reset, rotate, sliding, stable)\n"; return 1; }
        blooms.push_back(static_cast<BloomMode>(mode));
    }
    if (mems.empty() || blooms.empty() || optSeeds < 1) { std::cerr << "Empty --mems, --blooms or --seeds\n"; return 1; }
    if (outPath.empty()) outPath = "results/crosstest.csv";
    const size_t n = test.size();

    // resume: keep finished groups (all n test files present), drop unfinished ones
    std::map<std::string, std::vector<TreeScore>> done;
    std::map<std::string, std::vector<std::string>> doneLines;
    std::vector<std::string> groupOrder;
    std::string headerLine;
    bool appendMode = false;
    if (optResume) {
        std::ifstream old(outPath);
        std::string line;
        if (old && std::getline(old, line) && line.rfind("test,side,", 0) == 0) {
            headerLine = line;
            while (std::getline(old, line)) {
                std::vector<std::string> f;
                std::string cur;
                for (char c : line) { if (c == ',') { f.push_back(cur); cur.clear(); } else if (c != '\r') cur += c; }
                f.push_back(cur);
                if (f.size() != 15) continue;
                TreeScore t;
                t.precision = std::stod(f[6]); t.recall = std::stod(f[7]); t.f1 = std::stod(f[8]); t.fpr = std::stod(f[9]);
                t.hostsCaught = std::stol(f[10]); t.hostsTotal = std::stol(f[11]); t.falseHosts = std::stol(f[12]);
                std::string key = f[1] + "|" + f[2] + "|" + f[3] + "|" + f[4];
                if (!done.count(key)) groupOrder.push_back(key);
                done[key].push_back(t);
                doneLines[key].push_back(line);
            }
            appendMode = true;
        }
        old.close();
        size_t complete = 0;
        if (appendMode) {
            std::ofstream clean(outPath, std::ios::trunc);
            clean << headerLine << "\n";
            for (const std::string& key : groupOrder) {
                if (done[key].size() > n) {
                    done[key].erase(done[key].begin(), done[key].end() - static_cast<long>(n));
                    doneLines[key].erase(doneLines[key].begin(), doneLines[key].end() - static_cast<long>(n));
                }
                if (done[key].size() == n) { complete++; for (const std::string& l : doneLines[key]) clean << l << "\n"; }
                else done.erase(key);
            }
        }
        std::cout << "Resuming: " << complete << " finished run group(s) found in " << outPath << "\n";
    }
    std::ofstream csv(outPath, appendMode ? std::ios::app : std::ios::trunc);
    if (!csv) { std::cerr << "Could not write " << outPath << "\n"; return 1; }
    if (!appendMode)
        csv << "test,side,memory_kb,bloom,seed,offset,precision,recall,f1,fpr,hosts_caught,hosts_total,false_hosts,train_samples,test_samples\n";

    std::cout << "Cross-dataset test: train on " << train.size() << " capture(s), test on " << n << " capture(s), window "
              << base.windowSeconds << " s, " << optSeeds << " seed(s)\n";
    struct Agg { std::vector<double> macroF1, worst; long caught = 0, total = 0; };
    std::map<std::string, Agg> agg;
    std::vector<std::string> order;
    auto addRun = [&](const std::string& key, const std::vector<TreeScore>& scores) {
        if (!agg.count(key)) order.push_back(key);
        Agg& a = agg[key];
        double sum = 0, worst = 1;
        for (const TreeScore& t : scores) { sum += t.f1; a.caught += t.hostsCaught; a.total += t.hostsTotal; if (t.f1 < worst) worst = t.f1; }
        a.macroF1.push_back(sum / scores.size());
        a.worst.push_back(worst);
    };
    auto features = [&](const std::string& file, EngineSettings s, const std::vector<IpNet>& nets,
                        std::vector<Sample>& approx, std::vector<Sample>* exact) {
        s.truthNets = nets;
        s.featuresLabeledOnly = true;
        std::string f = "results/tmp_cross.csv", err;
        if (!makeFeatureFile(file, f, s)) return false;
        loadSamples(f, "approx", approx, err);
        if (exact) loadSamples(f, "exact", *exact, err);
        std::remove(f.c_str());
        return true;
    };
    auto runSide = [&](const std::string& side, const std::vector<Sample>& trainSet, const std::vector<std::vector<Sample>>& testSets,
                       const std::string& memText, const std::string& bloomText, unsigned seed, std::vector<TreeScore>& scores) {
        DecisionTree tree;
        tree.side = side; tree.maxDepth = optDepth; tree.maxWeight = optWeight;
        if (optThreshold >= 0) tree.decision = optThreshold;
        trainTree(tree, trainSet);
        scores.clear();
        for (size_t i = 0; i < n; i++) {
            TreeScore t = scoreOnly(tree, testSets[i]);
            scores.push_back(t);
            csv << baseName(test[i]) << "," << side << "," << memText << "," << bloomText << "," << seed << ",0,"
                << t.precision << "," << t.recall << "," << t.f1 << "," << t.fpr << "," << t.hostsCaught << "," << t.hostsTotal << ","
                << t.falseHosts << "," << trainSet.size() << "," << testSets[i].size() << "\n";
        }
        csv.flush();
    };

    int runs = 0, totalRuns = optSeeds * static_cast<int>(mems.size() * blooms.size());
    for (int si = 0; si < optSeeds; si++) {
        unsigned seed = base.seed + static_cast<unsigned>(si);
        bool exactDone = false;
        for (BloomMode bloom : blooms) {
            for (long mem : mems) {
                EngineSettings s = base;
                s.memoryKB = mem; s.bloomMode = bloom; s.seed = seed; s.windowOffset = 0;
                std::string key = "approx|" + std::to_string(mem) + "|" + bloomModeName(bloom) + "|" + std::to_string(seed);
                std::string exactKey = "exact|0|-|" + std::to_string(seed);
                if (!exactDone && done.count(exactKey)) { addRun("exact|-|-", done[exactKey]); exactDone = true; }
                if (exactDone && done.count(key)) {
                    addRun("approx|" + std::to_string(mem) + "|" + bloomModeName(bloom), done[key]);
                    runs++;
                    std::cout << "  run " << runs << "/" << totalRuns << ": already saved, skipped\n";
                    continue;
                }
                std::vector<Sample> trainA, trainE;
                for (const std::string& f : train) {
                    std::vector<Sample> a, e;
                    if (!features(f, s, trainNets, a, exactDone ? nullptr : &e)) { std::cerr << "Failed on " << f << "\n"; return 1; }
                    trainA.insert(trainA.end(), a.begin(), a.end());
                    trainE.insert(trainE.end(), e.begin(), e.end());
                }
                std::vector<std::vector<Sample>> testA(n), testE(n);
                for (size_t i = 0; i < n; i++)
                    if (!features(test[i], s, testNets, testA[i], exactDone ? nullptr : &testE[i])) { std::cerr << "Failed on " << test[i] << "\n"; return 1; }
                std::vector<TreeScore> scores;
                if (!exactDone) {
                    runSide("exact", trainE, testE, "0", "-", seed, scores);
                    addRun("exact|-|-", scores);
                    exactDone = true;
                }
                runSide("approx", trainA, testA, std::to_string(mem), bloomModeName(bloom), seed, scores);
                addRun("approx|" + std::to_string(mem) + "|" + bloomModeName(bloom), scores);
                runs++;
                std::cout << "  run " << runs << "/" << totalRuns << ": seed " << seed << ", " << bloomModeName(bloom) << ", " << mem << " KB done\n" << std::flush;
            }
        }
    }
    std::cout << "\n side    memory   Bloom     mean F1 over test captures (95% CI)   worst capture F1   infected hosts caught\n";
    for (const std::string& key : order) {
        const Agg& a = agg[key];
        std::vector<std::string> parts = splitList(std::string(key).replace(key.find('|'), 1, ",").replace(key.rfind('|'), 1, ","));
        double mean, half, wmean, whalf;
        meanCI(a.macroF1, mean, half);
        meanCI(a.worst, wmean, whalf);
        std::cout << " " << std::left << std::setw(7) << parts[0] << std::right << std::setw(6)
                  << (parts[1] == "-" ? std::string("-") : parts[1] + " KB") << "   " << std::left << std::setw(8) << parts[2] << std::right
                  << std::fixed << std::setprecision(3) << std::setw(10) << mean;
        if (a.macroF1.size() > 1) std::cout << " +/- " << std::setw(5) << half; else std::cout << "          ";
        std::cout << std::setw(24) << wmean << std::setw(15) << a.caught << "/" << a.total << "\n";
    }
    std::cout << "\nOne row per test capture and run saved in " << outPath << "\n";
    return 0;
}

// ---------- menu ----------
static void showMenu() {
    std::cout << "\n===== Streaming Network Traffic Monitor =====\n"
                 " 1. Open data file\n"
                 " 2. Choose mode (exact / approximate / both)\n"
                 " 3. Set memory budget (KB)\n"
                 " 4. Set k (top devices)\n"
                 " 5. Set scan threshold (new connections per window)\n"
                 " 6. Set flood threshold (flows per window)\n"
                 " 7. Set window length (seconds)\n"
                 " 8. Set Bloom filter reset (never / reset / rotate)\n"
                 " 9. Run the stream\n"
                 "10. Show results again\n"
                 "11. Save results (CSV + dashboard JSON)\n"
                 " 0. Exit\n"
                 "Choice: ";
}

static int menu() {
    EngineSettings s;
    EngineResults r;
    std::string file, line;
    bool haveResults = false;
    while (true) {
        showMenu();
        if (!std::getline(std::cin, line)) return 0;
        long choice = -1;
        try { size_t used; choice = std::stol(line, &used); if (used != line.size()) choice = -1; } catch (...) { choice = -1; }

        if (choice == 0) return 0;
        else if (choice == 1) {
            std::cout << "Enter data file: ";
            std::getline(std::cin, line);
            std::ifstream test(line);
            if (!test) std::cout << "File not found.\n";
            else { file = line; std::cout << "Using " << file << "\n"; }
        } else if (choice == 2) {
            std::cout << "Enter mode (exact / approximate / both): ";
            std::getline(std::cin, line);
            if (line == "exact") { s.runExact = true; s.runApprox = false; }
            else if (line == "approximate") { s.runExact = false; s.runApprox = true; }
            else if (line == "both") { s.runExact = s.runApprox = true; }
            else { std::cout << "Invalid mode. Keeping the old mode.\n"; continue; }
            std::cout << "Mode set to " << line << ".\n";
        } else if (choice == 3) readLong(std::cin, std::cout, "memory (KB)", 8, 65536, s.memoryKB);
        else if (choice == 4) { long k = s.k; if (readLong(std::cin, std::cout, "k", 1, 1000, k)) s.k = static_cast<int>(k); }
        else if (choice == 5) readLong(std::cin, std::cout, "scan threshold", 0, 10000000, s.scanThreshold);
        else if (choice == 6) readLong(std::cin, std::cout, "flood threshold", 0, 10000000, s.floodThreshold);
        else if (choice == 7) { long w = static_cast<long>(s.windowSeconds); if (readLong(std::cin, std::cout, "window (seconds)", 1, 86400, w)) s.windowSeconds = w; }
        else if (choice == 8) {
            std::cout << "Enter Bloom reset (never / reset / rotate): ";
            std::getline(std::cin, line);
            int m = parseBloom(line);
            if (m < 0) std::cout << "Invalid choice. Keeping " << bloomModeName(s.bloomMode) << ".\n";
            else { s.bloomMode = m; std::cout << "Bloom reset set to " << line << ".\n"; }
        } else if (choice == 9) {
            if (file.empty()) { std::cout << "Open a file first.\n"; continue; }
            long bad = 0;
            std::string error;
            std::cout << "Processing " << file << " ...\n";
            if (!runFile(file, s, r, bad, error)) { std::cout << error << "\n"; continue; }
            haveResults = true;
            std::cout << "Skipped bad lines: " << bad << "\n";
            printSummary(std::cout, s, r);
        } else if (choice == 10) {
            if (!haveResults) std::cout << "Run the stream first.\n";
            else printSummary(std::cout, s, r);
        } else if (choice == 11) {
            if (!haveResults) { std::cout << "Run the stream first.\n"; continue; }
            if (saveResults("results", r, std::cout) &&
                saveDashboardJson("results/dashboard_" + baseName(file) + ".json", baseName(file), s, r, std::cout))
                std::cout << "Saved results/topk.csv, results/alerts.csv, results/dashboard_" << baseName(file) << ".json\n";
        } else {
            std::cout << "Invalid choice.\n";
        }
    }
}

int main(int argc, char** argv) {
    if (argc < 2) return menu();
    std::string cmd = argv[1];
    EngineSettings s;
    std::vector<std::string> files;
    int runs = 5;
    std::string outPath;
    if (!parseOptions(argc, argv, 2, s, files, runs, outPath)) { std::cerr << "Invalid options.\n"; return 1; }
    if (cmd == "run") return commandRun(s, files, outPath);
    if (cmd == "stream") return commandStream(s, files);
    if (cmd == "bench") return commandBench(s, files, runs, outPath);
    if (cmd == "sweep") return commandSweep(s, files);
    if (cmd == "features") return commandFeatures(s, files, outPath);
    if (cmd == "train") return commandTrain(files, optSide, optDepth, outPath);
    if (cmd == "test") return commandTest(files, optModel);
    if (cmd == "mlsweep") return commandMlSweep(s, files, outPath);
    if (cmd == "loso") return commandLoso(s, files, outPath);
    if (cmd == "crosstest") return commandCrosstest(s, files, outPath);
    std::cerr << "Unknown command. Use: run, bench, sweep, features, train, or test (or no arguments for the menu).\n";
    return 1;
}
