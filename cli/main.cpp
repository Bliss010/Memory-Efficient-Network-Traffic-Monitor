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
//   Analyst filters: --local-net 147.32.0.0/16[,10.0.0.0/8] --min-flows 3 --allow 1.2.3.4,5.6.7.8 (or --allow @file)
//   Out-of-order capture timestamps: --reorder 100000 (min-heap reorder buffer)
// Options: --mem KB --scan N --flood N --window SEC --bloom never|reset|rotate --k N --runs N --out PATH
//          --model-exact tree_exact.txt --model-approx tree_approx.txt  (run: alerts from decision trees)
#include <algorithm>
#include <chrono>
#include <cstdio>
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

static int parseBloom(const std::string& s) {
    if (s == "never") return BLOOM_NEVER;
    if (s == "reset") return BLOOM_RESET;
    if (s == "rotate") return BLOOM_ROTATE;
    return -1;
}

// ---------- options for the command-line modes ----------
static std::string optSide = "exact", optModel;
static int optDepth = 6;
static double optWeight = 10;
static float optThreshold = -1;   // -1 = keep the model's own setting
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
    const int modes[] = {BLOOM_NEVER, BLOOM_RESET, BLOOM_ROTATE};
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
    std::cerr << "Unknown command. Use: run, bench, sweep, features, train, or test (or no arguments for the menu).\n";
    return 1;
}
