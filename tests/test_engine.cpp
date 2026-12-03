// Unit tests for the Streaming Network Traffic Monitor engine.
// Each CHECK prints PASS or FAIL; the program returns 1 if anything failed.
// Build (from the repository root):
//   g++ -std=c++17 -O2 -Isrc -o run_tests tests/test_engine.cpp src/engine.cpp src/export.cpp src/record.cpp src/exact_table.cpp src/min_heap.cpp src/bloom_filter.cpp src/count_min_sketch.cpp src/approx_topk.cpp src/hash.cpp src/decision_tree.cpp
// Run:  run_tests   (from the repository root, so tests/test_data/ is found)
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include "bloom_filter.h"
#include "count_min_sketch.h"
#include "decision_tree.h"
#include "engine.h"
#include "exact_table.h"
#include "export.h"
#include "min_heap.h"
#include "record.h"

static int passed = 0, failed = 0;
#define CHECK(name, cond) do { if (cond) { passed++; std::cout << "PASS  " << name << "\n"; } \
                               else { failed++; std::cout << "FAIL  " << name << "\n"; } } while (0)

static const std::string DATA = "tests/test_data/";

static std::vector<Record> readAll(const std::string& file) {
    std::vector<Record> recs;
    long bad = 0;
    loadRecords(DATA + file, recs, bad);
    return recs;
}

static bool findAlert(const std::vector<Alert>& list, const std::string& ip, long value) {
    for (const Alert& a : list) if (a.ip == ip && a.value == value) return true;
    return false;
}

int main() {
    // ---------- record parsing ----------
    Record r;
    CHECK("parseLine accepts a valid line", parseLine("1700000000.5,10.0.0.1,10.0.1.1,443,6,100,0", r) &&
          r.src == "10.0.0.1" && r.dstPort == 443 && r.bytes == 100 && r.label == 0);
    CHECK("parseLine accepts label 2 (unverified)", parseLine("1.0,a,b,80,6,1,2", r) && r.label == 2);
    CHECK("parseLine rejects missing fields", !parseLine("1700000000,10.0.0.1,10.0.1.1", r));
    CHECK("parseLine rejects text in a number field", !parseLine("1,10.0.0.1,10.0.1.1,443,6,abc,0", r));
    CHECK("parseLine rejects an empty IP", !parseLine("1,,10.0.1.1,443,6,100,0", r));
    CHECK("parseLine rejects port 99999", !parseLine("1,a,b,99999,6,100,0", r));
    CHECK("parseLine rejects negative bytes", !parseLine("1,a,b,80,6,-5,0", r));
    CHECK("parseLine rejects too many fields", !parseLine("1,a,b,80,6,1,0,extra", r));
    CHECK("parseLine rejects label 3", !parseLine("1,a,b,80,6,1,3", r));

    // TC15: broken lines file (5 valid, 7 broken)
    {
        EngineSettings s;
        EngineResults res;
        long bad = 0;
        std::string err;
        bool ok = runFile(DATA + "tc11_broken_lines.csv", s, res, bad, err);
        CHECK("TC15 broken lines: 5 valid, 7 skipped", ok && res.records == 5 && bad == 7);
    }

    // ---------- exact hash table (chaining) ----------
    {
        ExactTable t;
        tableInit(t, 16);
        for (const Record& rec : readAll("tc01_small_known.csv")) hashUpdate(t, rec.src);
        CHECK("TC01 exact counts 8/6/4/2", hashCount(t, "10.0.0.1") == 8 && hashCount(t, "10.0.0.2") == 6 &&
              hashCount(t, "10.0.0.3") == 4 && hashCount(t, "10.0.0.4") == 2 && t.size == 4);
        ExactTable pairs;
        tableInit(pairs, 16);
        for (const Record& rec : readAll("tc01_small_known.csv")) hashAddPair(pairs, rec.src + "|" + rec.dst);
        CHECK("TC01 distinct connections = 10", pairs.size == 10);
        CHECK("Unknown key has count 0", hashCount(t, "9.9.9.9") == 0);
        CHECK("Empty key is rejected", hashUpdate(t, "") == 0 && t.size == 4);
        tableFree(t);
        tableFree(pairs);
    }
    {
        ExactTable t;
        tableInit(t, 1);   // one bucket: every key collides
        hashUpdate(t, "a"); hashUpdate(t, "a"); hashUpdate(t, "b");
        CHECK("Forced collision keeps keys separate (2 and 1)", hashCount(t, "a") == 2 && hashCount(t, "b") == 1);
        bool allRight = true;
        for (int i = 0; i < 10000; i++) hashUpdate(t, "key" + std::to_string(i), i % 7 + 1);
        for (int i = 0; i < 10000; i++) if (hashCount(t, "key" + std::to_string(i)) != i % 7 + 1) allRight = false;
        CHECK("Table grows and keeps 10,000 counts correct", allRight && t.bucketCount > 1000 && t.size == 10002);
        tableFree(t);
    }

    // ---------- min-heap top-k ----------
    {
        ExactTable t;
        tableInit(t, 16);
        for (const Record& rec : readAll("tc01_small_known.csv")) hashUpdate(t, rec.src);
        DeviceCount out[100];
        int n = heapTopK(t, 3, out);
        CHECK("TC01 top-3 in order", n == 3 && out[0].ip == "10.0.0.1" && out[1].ip == "10.0.0.2" && out[2].ip == "10.0.0.3");
        CHECK("k = 0 returns nothing", heapTopK(t, 0, out) == 0);
        tableFree(t);
        ExactTable five;
        tableInit(five, 16);
        for (const Record& rec : readAll("tc08_five_devices.csv")) hashUpdate(five, rec.src);
        n = heapTopK(five, 100, out);
        CHECK("TC10 k larger than devices returns all 5 in order", n == 5 && out[0].count == 5 && out[4].count == 1 &&
              out[0].ip == "10.0.0.25");
        n = heapTopK(five, 1, out);
        CHECK("TC11 k = 1 returns 10.0.0.25", n == 1 && out[0].ip == "10.0.0.25" && out[0].count == 5);
        tableFree(five);
        ExactTable ties;
        tableInit(ties, 16);
        hashUpdate(ties, "B", 3); hashUpdate(ties, "A", 3);
        n = heapTopK(ties, 2, out);
        CHECK("Equal counts: smaller IP first", n == 2 && out[0].ip == "A" && out[1].ip == "B");
        tableFree(ties);
    }

    // ---------- Count-Min Sketch ----------
    {
        std::vector<Record> recs = readAll("tc02_random_10000.csv");
        for (long kb : {1L, 64L}) {
            CountMinSketch c;
            cmsInit(c, kb, 4);
            ExactTable t;
            tableInit(t, 64);
            for (const Record& rec : recs) { cmsUpdate(c, rec.src); hashUpdate(t, rec.src); }
            long under = 0;
            tableForEach(t, [&](const std::string& ip, long truth) { if (cmsEstimate(c, ip) < truth) under++; });
            CHECK("Count-Min never undercounts (" + std::to_string(kb) + " KB)", under == 0);
            CHECK("Count-Min memory fits the budget (" + std::to_string(kb) + " KB)", cmsMemoryBytes(c) <= static_cast<size_t>(kb) * 1024);
            cmsFree(c);
            tableFree(t);
        }
        CountMinSketch bad;
        CHECK("Count-Min rejects 0 KB and 0 rows", !cmsInit(bad, 0, 4) && !cmsInit(bad, 64, 0));
    }

    // ---------- Bloom filter ----------
    {
        BloomFilter b;
        bloomInit(b, 64 * 1024, 4);
        for (int i = 0; i < 10000; i++) bloomInsert(b, "conn" + std::to_string(i));
        bool noFalseNegatives = true;
        for (int i = 0; i < 10000; i++) if (!bloomContains(b, "conn" + std::to_string(i))) noFalseNegatives = false;
        CHECK("Bloom filter: every inserted connection is found (no false negatives)", noFalseNegatives);
        double fill = bloomFillRatio(b);
        CHECK("Bloom filter fill ratio is between 0 and 1", fill > 0 && fill < 1);
        bloomClear(b);
        CHECK("Bloom filter clear forgets everything", !bloomContains(b, "conn1") && bloomFillRatio(b) == 0);
        bloomFree(b);
        BloomFilter bad;
        CHECK("Bloom filter rejects 0 bytes and 0 hashes", !bloomInit(bad, 0, 4) && !bloomInit(bad, 1024, 0));
    }

    // ---------- engine: detection ----------
    {
        EngineSettings s;
        s.windowSeconds = 1000; s.scanThreshold = 50; s.floodThreshold = 1000000;
        EngineResults res;
        runRecords(readAll("tc04_spike.csv"), s, res);
        CHECK("TC04 exact: exactly 1 alert, 10.0.0.99 with 100 new", res.exactAlerts.size() == 1 && findAlert(res.exactAlerts, "10.0.0.99", 100));
        CHECK("TC04 approximate: same alert", res.approxAlerts.size() == 1 && findAlert(res.approxAlerts, "10.0.0.99", 100));
        CHECK("TC05 alerts match labels: precision 1, recall 1", res.exact.tp == 1 && res.exact.fp == 0 && res.exact.fn == 0);
    }
    {
        EngineSettings s;
        s.windowSeconds = 1000; s.scanThreshold = 0; s.floodThreshold = 1000000;
        EngineResults res;
        runRecords(readAll("tc01_small_known.csv"), s, res);
        CHECK("TC13 threshold 0 flags all 4 devices (4/3/2/1 new)", res.exactAlerts.size() == 4 &&
              findAlert(res.exactAlerts, "10.0.0.1", 4) && findAlert(res.exactAlerts, "10.0.0.2", 3) &&
              findAlert(res.exactAlerts, "10.0.0.3", 2) && findAlert(res.exactAlerts, "10.0.0.4", 1));
    }
    {
        EngineSettings s;
        s.memoryKB = 1024;
        EngineResults res;
        runRecords(readAll("tc02_random_10000.csv"), s, res);
        // Several valid answers exist when devices tie, so check the counts rank by rank, not the IPs.
        bool sameCounts = res.topApprox.size() == res.topExact.size();
        for (size_t i = 0; sameCounts && i < res.topExact.size(); i++)
            if (res.topApprox[i].count != res.topExact[i].count) sameCounts = false;
        CHECK("Approximate top-10 has the same counts as exact at 1 MB (ties allowed)", sameCounts && res.cmsUndercounts == 0);
        s.memoryKB = 8;
        runRecords(readAll("tc02_random_10000.csv"), s, res);
        CHECK("TC12 tiny memory (8 KB) still runs, no undercounts", res.records == 10000 && res.cmsUndercounts == 0);
    }

    // ---------- engine: boundary and invalid input ----------
    {
        EngineSettings s;
        EngineResults res;
        long bad = 0;
        std::string err;
        CHECK("TC07 empty file: 'No records'", !runFile(DATA + "tc05_empty.csv", s, res, bad, err) && err == "No records");
        err.clear();
        CHECK("TC08 header only: 'No records'", !runFile(DATA + "tc06_header_only.csv", s, res, bad, err) && err == "No records");
        err.clear();
        CHECK("TC14 missing file: 'File not found'", !runFile(DATA + "nofile.csv", s, res, bad, err) && err.find("File not found") == 0);
        bool ok = runFile(DATA + "tc07_one_record.csv", s, res, bad, err);
        CHECK("TC09 one record: count 1, top-k has 1 device", ok && res.records == 1 && res.topExact.size() == 1 && res.topExact[0].count == 1);
    }
    {
        Engine e;
        EngineSettings s;
        s.memoryKB = 0;
        CHECK("TC19 memory 0 is rejected", !engineBegin(e, s));
        s = EngineSettings(); s.k = 0;
        CHECK("TC18 k = 0 is rejected", !engineBegin(e, s));
        s = EngineSettings(); s.windowSeconds = 0;
        CHECK("Window length 0 is rejected", !engineBegin(e, s));
    }
    {
        EngineSettings s;
        EngineResults res;
        runRecords(readAll("tc01_small_known.csv"), s, res);
        std::ostringstream quiet;
        CHECK("TC06 results are saved to an existing folder", saveResults("tests", res, quiet));
        CHECK("Saving to a missing folder fails without crashing", !saveResults("no_such_folder/x", res, quiet));
        std::remove("tests/topk.csv");
        std::remove("tests/alerts.csv");
    }

    // ---------- decision tree ----------
    {
        std::vector<Sample> data;
        for (int i = 0; i < 400; i++) {
            Sample s;
            int attack = i % 4 == 0;
            for (int f = 0; f < NUM_FEATURES; f++) s.x[f] = static_cast<float>(i % 13);
            s.x[3] = attack ? 30.0f + i % 5 : 1.0f + i % 3;   // distinct ports separates the classes
            s.label = attack;
            s.window = i;
            s.ip = attack ? "bot" : "host" + std::to_string(i % 20);
            data.push_back(s);
        }
        DecisionTree tree;
        tree.side = "approx";
        trainTree(tree, data);
        int errors = 0;
        for (const Sample& s : data) if (predict(tree, s) != s.label) errors++;
        CHECK("Decision tree learns a separable rule (0 errors)", errors == 0);
        CHECK("Decision tree splits on distinct ports", tree.nodes.size() >= 3 && tree.nodes[0].feature == 3);
        saveTree(tree, "tests/tmp_tree.txt");
        DecisionTree loaded;
        bool same = loadTree(loaded, "tests/tmp_tree.txt") && loaded.side == "approx" && loaded.nodes.size() == tree.nodes.size();
        for (const Sample& s : data) if (predict(loaded, s) != predict(tree, s)) same = false;
        CHECK("Saved and reloaded tree gives the same predictions", same);
        std::remove("tests/tmp_tree.txt");
        DecisionTree empty;
        CHECK("Loading a missing model file fails", !loadTree(empty, "tests/no_model.txt"));
    }

    std::cout << "\n" << passed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}
