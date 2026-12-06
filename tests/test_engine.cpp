// Unit tests for the Streaming Network Traffic Monitor engine.
// Each CHECK prints PASS or FAIL; the program returns 1 if anything failed.
// Build: see the README (CMake, make, or build.ps1).
// Run:  run_tests   (from the repository root, so tests/test_data/ is found)
#include <fstream>
#include <algorithm>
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
#include "stable_bloom.h"
#include "traffic_source.h"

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
            tableForEach(t, [&](const std::string& ip, long truth) { if (static_cast<long long>(cmsEstimate(c, ip)) < truth) under++; });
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


    // ---------- traffic sources and line formats ----------
    {
        LineParser p(LineFormat::Auto);
        Record rec;
        CHECK("Auto format skips our CSV header", p.parse("timestamp,src_ip,dst_ip,dst_port,protocol,bytes,label", rec) == 0);
        CHECK("Auto format reads a CSV record", p.parse("5.5,a,b,80,6,10,1", rec) == 1 && rec.src == "a" && rec.label == 1);
        CHECK("Broken CSV line is reported as bad", p.parse("5.5,a,b", rec) == -1);
    }
    {
        LineParser p(LineFormat::Auto);
        Record rec;
        p.parse("#separator \\x09", rec);
        p.parse("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\torig_bytes\tresp_bytes", rec);
        int r = p.parse("1700000000.5\tC1\t10.0.0.1\t5555\t10.0.0.2\t443\ttcp\t100\t-", rec);
        CHECK("Zeek conn.log: header detected and record read", p.format() == LineFormat::Zeek && r == 1 &&
              rec.src == "10.0.0.1" && rec.dst == "10.0.0.2" && rec.dstPort == 443 && rec.protocol == 6 && rec.bytes == 100 && rec.label == 2);
        CHECK("Zeek comment lines are not data", p.parse("#close\t2026-12-03", rec) == 0);
        LineParser noHeader(LineFormat::Zeek);
        CHECK("Zeek line without a #fields header is bad", noHeader.parse("1\tC\ta\t1\tb\t2\ttcp\t1\t1", rec) == -1);
    }
    {
        LineParser p(LineFormat::Tshark);
        Record rec;
        CHECK("tshark TCP packet", p.parse("1700000000.1,1.1.1.1,2.2.2.2,443,,6,60", rec) == 1 && rec.dstPort == 443 && rec.protocol == 6 && rec.bytes == 60);
        CHECK("tshark UDP packet uses the UDP port", p.parse("1700000000.2,1.1.1.1,2.2.2.2,,53,17,80", rec) == 1 && rec.dstPort == 53);
        CHECK("tshark non-IP packet is skipped quietly", p.parse("1700000000.3,,,,,,42", rec) == 0);
        CHECK("tshark line with a bad time is bad", p.parse("abc,1.1.1.1,2.2.2.2,443,,6,60", rec) == -1);
    }
    {
        LineParser p(LineFormat::Auto);
        Record rec;
        p.parse("ts,te,td,sa,da,sp,dp,pr,flg,fwd,stos,ipkt,ibyt", rec);
        int r = p.parse("2026-01-15 13:00:00.000,2026-01-15 13:00:01,1,172.16.0.5,10.0.0.9,5000,22,TCP,.A,0,0,4,300", rec);
        CHECK("nfdump CSV: header detected, UTC date read", p.format() == LineFormat::Nfdump && r == 1 &&
              rec.timestamp == 1768482000.0 && rec.dstPort == 22 && rec.protocol == 6 && rec.bytes == 300);
        CHECK("nfdump summary line is not data", p.parse("Summary: total flows: 1", rec) == 0);
    }
    {
        LineFormat f;
        CHECK("Format names parse, unknown name is rejected", parseFormat("zeek", f) && f == LineFormat::Zeek && !parseFormat("pcap", f));
        ReplaySource src(DATA + "tc01_small_known.csv", LineFormat::Auto, 0);
        Record rec;
        long n = 0;
        while (src.next(rec)) n++;
        CHECK("Replay source reads all 20 records of TC01", src.ok() && n == 20 && src.badLines == 0);
        ReplaySource missing(DATA + "nofile.csv", LineFormat::Auto, 0);
        CHECK("Replay source reports a missing file", !missing.ok());
        std::istringstream in("timestamp,src_ip,dst_ip,dst_port,protocol,bytes,label\n1,a,b,80,6,1,0\nbroken\n");
        StreamSource ss(in, LineFormat::Auto);
        n = 0;
        while (ss.next(rec)) n++;
        CHECK("Stream source reads stdin-style input and counts bad lines", n == 1 && ss.badLines == 1);
    }
    {
        // The live hook fires once per window, with that window's alerts, and live mode forgets old alerts.
        EngineSettings s;
        s.windowSeconds = 1000; s.scanThreshold = 50; s.floodThreshold = 1000000; s.keepHistory = false;
        Engine e;
        engineBegin(e, s);
        int calls = 0;
        size_t alertsSeen = 0;
        e.onWindow = [&](const Engine& en, size_t ef, size_t) { calls++; alertsSeen += en.r.exactAlerts.size() - ef; };
        ReplaySource src(DATA + "tc04_spike.csv", LineFormat::Auto, 0);
        runSource(e, src);
        CHECK("Live hook: called per window with the spike alert", calls == 1 && alertsSeen == 1);
        CHECK("Live mode keeps no alert history", e.r.exactAlerts.empty() && e.r.windowList.empty());
        engineFree(e);
    }

    // ---------- analyst filters ----------
    {
        IpNet n;
        std::vector<IpNet> nets;
        CHECK("Network 147.32.0.0/16 parses", parseIpNet("147.32.0.0/16", n) && n.mask == 0xFFFF0000u);
        CHECK("Bad networks are rejected", !parseIpNet("147.32.0.0/40", n) && !parseIpNet("300.1.1.1/8", n) && !parseIpNet("abc", n));
        CHECK("A list of networks parses", parseIpNets("147.32.0.0/16,10.0.0.0/8", nets) && nets.size() == 2);
        CHECK("Inside / outside / IPv6 checks", inNetworks("147.32.84.165", nets) && inNetworks("10.9.9.9", nets) &&
              !inNetworks("8.8.8.8", nets) && !inNetworks("2001::1", nets));
        // IPv6 home networks
        IpNet n6;
        std::vector<IpNet> v6, mixed;
        CHECK("IPv6 network 2001:db8::/32 parses", parseIpNet("2001:db8::/32", n6) && n6.v6 && n6.prefix6 == 32);
        CHECK("IPv6 parsing: full form, '::' shorthand and embedded IPv4", ([] {
            unsigned char a[16], b[16], c[16];
            bool ok = parseIpv6("2001:0db8:0000:0000:0000:0000:0000:0001", a) && parseIpv6("2001:db8::1", b) && parseIpv6("::ffff:10.1.2.3", c);
            for (int i = 0; i < 16; i++) ok = ok && a[i] == b[i];
            return ok && c[10] == 0xFF && c[11] == 0xFF && c[12] == 10 && c[15] == 3;
        }()));
        CHECK("Bad IPv6 networks are rejected",
              !parseIpNet("2001:::1/32", n6) && !parseIpNet("2001::1::2/64", n6) && !parseIpNet("12345::/16", n6) &&
              !parseIpNet("2001:db8::/129", n6) && !parseIpNet("2001:db8:g::/32", n6) && !parseIpNet("1:2:3:4:5:6:7:8:9", n6));
        CHECK("Inside / outside an IPv6 network",
              parseIpNets("2001:db8::/32", v6) && inNetworks("2001:db8::1", v6) && inNetworks("2001:DB8:ffff::abcd", v6) &&
              !inNetworks("2001:db9::1", v6) && !inNetworks("147.32.84.165", v6));
        CHECK("IPv6 prefix not on a byte boundary (fe80::/10)", ([] {
            std::vector<IpNet> ll;
            return parseIpNets("fe80::/10", ll) && inNetworks("fe80::1", ll) && inNetworks("febf::1", ll) && !inNetworks("fec0::1", ll);
        }()));
        CHECK("Mixed IPv4 + IPv6 list: each address matches its own family",
              parseIpNets("147.32.0.0/16,2001:db8::/32", mixed) && mixed.size() == 2 && inNetworks("147.32.84.165", mixed) &&
              inNetworks("2001:db8::5", mixed) && !inNetworks("8.8.8.8", mixed) && !inNetworks("2002::1", mixed));
        CHECK("Host bits are cleared (2001:db8::99/32 equals 2001:db8::/32)", ([] {
            IpNet x, y;
            bool ok = parseIpNet("2001:db8::99/32", x) && parseIpNet("2001:db8::/32", y);
            for (int i = 0; i < 16; i++) ok = ok && x.address6[i] == y.address6[i];
            return ok;
        }()));
        EngineSettings s;
        s.windowSeconds = 1000; s.scanThreshold = 50; s.floodThreshold = 1000000;
        EngineResults res;
        parseIpNets("192.168.0.0/16", s.localNets);
        runRecords(readAll("tc04_spike.csv"), s, res);
        CHECK("Alerts outside the local network are dropped", res.exactAlerts.empty());
        s.localNets.clear();
        parseIpNets("10.0.0.0/8", s.localNets);
        runRecords(readAll("tc04_spike.csv"), s, res);
        CHECK("Alerts inside the local network are kept", res.exactAlerts.size() == 1);
        s.localNets.clear();
        s.minFlows = 1000;
        runRecords(readAll("tc04_spike.csv"), s, res);
        CHECK("Devices with too few flows are not alerted on", res.exactAlerts.empty());
    }

    // ---------- 64-bit byte counts (a long is only 32 bits on Windows) ----------
    {
        Record big;
        CHECK("A 5 GB flow parses without overflow", parseLine("1,a,b,80,6,5000000000,0", big) && big.bytes == 5000000000LL);
        ExactTable t;
        tableInit(t, 8);
        hashUpdate(t, "a", 3000000000LL);
        hashUpdate(t, "a", 3000000000LL);
        CHECK("Exact table totals past 4 billion stay correct", hashCount(t, "a") == 6000000000LL);
        tableFree(t);
    }

    // ---------- reorder buffer and allow-list ----------
    {
        std::istringstream in("timestamp,src_ip,dst_ip,dst_port,protocol,bytes,label\n"
                              "3,a,b,80,6,1,0\n1,a,b,80,6,1,0\n2,a,b,80,6,1,0\n5,a,b,80,6,1,0\n4,a,b,80,6,1,0\n");
        StreamSource raw(in, LineFormat::Auto);
        ReorderSource sorted(raw, 3);
        Record rec;
        std::vector<double> got;
        while (sorted.next(rec)) got.push_back(rec.timestamp);
        CHECK("Reorder buffer (size 3) puts 3,1,2,5,4 back in order", got == std::vector<double>({1, 2, 3, 4, 5}));

        EngineSettings s;
        s.keepHistory = true;
        Engine e;
        engineBegin(e, s);
        std::istringstream in2("timestamp,src_ip,dst_ip,dst_port,protocol,bytes,label\n3,a,b,80,6,1,0\n1,a,b,80,6,1,0\n2,a,b,80,6,1,0\n");
        StreamSource raw2(in2, LineFormat::Auto);
        runSource(e, raw2);
        CHECK("Out-of-order records are counted (in 3,1,2 only 1 is earlier than the one before it)", e.r.outOfOrder == 1);
        engineFree(e);

        EngineSettings a;
        a.windowSeconds = 1000; a.scanThreshold = 50; a.floodThreshold = 1000000;
        a.allowList.push_back("10.0.0.99");
        EngineResults res;
        runRecords(readAll("tc04_spike.csv"), a, res);
        CHECK("Allow-listed device is never alerted on", res.exactAlerts.empty());
    }

    // ---------- experiment controls: seeds, window offset, ground-truth network ----------
    {
        std::vector<Record> recs = readAll("tc02_random_10000.csv");
        EngineSettings a; a.memoryKB = 8; a.windowSeconds = 60;
        EngineSettings b = a; b.seed = 0;
        EngineResults ra, rb;
        runRecords(recs, a, ra); runRecords(recs, b, rb);
        CHECK("Seed 0 reproduces the original run exactly", ra.cmsAverageRelativeError == rb.cmsAverageRelativeError &&
              ra.approxAlerts.size() == rb.approxAlerts.size() && ra.bloomMissedNew == rb.bloomMissedNew);
        EngineSettings c = a; c.seed = 7;
        EngineResults rc;
        runRecords(recs, c, rc);
        CHECK("Another seed gives different hash functions (different sketch error)", rc.cmsAverageRelativeError != ra.cmsAverageRelativeError);
        CHECK("Another seed still never undercounts", rc.cmsUndercounts == 0);

        CountMinSketch s1, s2;
        cmsInit(s1, 4, 4); cmsInit(s2, 4, 4, 3);
        CHECK("Count-Min salt changes the row seeds", s1.seeds[0] != s2.seeds[0]);
        cmsFree(s1); cmsFree(s2);
        BloomFilter bf;
        bloomInit(bf, 1024, 4, 9);
        bool allFound = true;
        for (int i = 0; i < 200; i++) bloomInsert(bf, "k" + std::to_string(i));
        for (int i = 0; i < 200; i++) allFound = allFound && bloomContains(bf, "k" + std::to_string(i));
        CHECK("Bloom filter with another seed has no false negatives", allFound && bf.seed1 != 0x12345678u);
        bloomClear(bf);
        CHECK("Clearing a Bloom filter keeps its seeds", bf.seed1 != 0x12345678u);
        bloomFree(bf);
    }
    {
        EngineSettings s; s.windowSeconds = 10;
        EngineResults r0, r5;
        std::vector<Record> recs = readAll("tc01_small_known.csv");   // timestamps 1700000000 .. 1700000019
        runRecords(recs, s, r0);
        s.windowOffset = 5;
        runRecords(recs, s, r5);
        CHECK("Window offset 5 s shifts the boundaries (2 windows become 3)", r0.windows == 2 && r5.windows == 3);
    }
    {
        EngineSettings s; s.windowSeconds = 1000; s.scanThreshold = 50; s.floodThreshold = 1000000;
        EngineResults all, inside;
        runRecords(readAll("tc04_spike.csv"), s, all);
        parseIpNets("192.168.0.0/16", s.truthNets);
        runRecords(readAll("tc04_spike.csv"), s, inside);
        CHECK("Ground-truth network: infected hosts outside it are not counted", all.totalAttackers == 1 && inside.totalAttackers == 0);
        CHECK("Ground-truth network does not change detection itself", all.exactAlerts.size() == inside.exactAlerts.size());
    }
    {
        EngineSettings s; s.windowSeconds = 1000;
        std::ostringstream full, labeled;
        EngineResults r;
        std::vector<Record> mixed;
        const char* rows[] = {"1,10.0.0.1,10.0.9.1,80,6,10,1", "2,10.0.0.2,10.0.9.1,80,6,10,0", "3,10.0.0.3,10.0.9.1,80,6,10,2",
                              "4,10.0.0.4,10.0.9.1,80,6,10,2"};
        for (const char* row : rows) { Record rec; parseLine(row, rec); mixed.push_back(rec); }
        s.featuresOut = &full; runRecords(mixed, s, r);
        s.featuresOut = &labeled; s.featuresLabeledOnly = true; runRecords(mixed, s, r);
        auto lines = [](const std::string& x) { return std::count(x.begin(), x.end(), '\n'); };
        CHECK("Labeled-only features drop background device-windows (4 devices -> 2)", lines(full.str()) == 4 && lines(labeled.str()) == 2);
    }

    // ---------- R3: Stable Bloom filter, sliding window, exact forgetting, conservative Count-Min ----------
    {
        CHECK("Stable Bloom: P from the paper's formula is 30 (K = 4, Max = 3, 1% target)", sbDecrementsFor(4, 3, 1u << 24, 0.01) == 30);
        StableBloom sb;
        CHECK("Stable Bloom: rejects too little memory", !sbInit(sb, 4, 4));
        sbInit(sb, 4096, 4);                                     // 16,384 two-bit cells
        bool justInserted = true;
        for (int i = 0; i < 200000; i++) {
            std::string k = "c" + std::to_string(i);
            sbInsert(sb, k);
            if (i % 997 == 0) justInserted = justInserted && sbContains(sb, k);
        }
        CHECK("Stable Bloom: a key just inserted is always found", justInserted);
        int fp = 0;
        for (int i = 0; i < 20000; i++) fp += sbContains(sb, "fresh" + std::to_string(i));
        double rate = fp / 20000.0;
        CHECK("Stable Bloom: after 200,000 inserts into 4 KB it has not filled up (false positives under 5%)", rate < 0.05);
        int oldFound = 0;
        for (int i = 0; i < 1000; i++) oldFound += sbContains(sb, "c" + std::to_string(i));
        CHECK("Stable Bloom: old keys fade (most of the first 1,000 are forgotten)", oldFound < 500);
        BloomFilter plain;
        bloomInit(plain, 4096, 4);
        for (int i = 0; i < 200000; i++) bloomInsert(plain, "c" + std::to_string(i));
        int pfp = 0;
        for (int i = 0; i < 20000; i++) pfp += bloomContains(plain, "fresh" + std::to_string(i));
        CHECK("A plain Bloom filter of the same size is full (almost every fresh key looks seen)", pfp > 19000);
        bloomFree(plain);
    }
    {
        // "a" contacts "b" in windows 0, 2 and 6; "z" sends one flow in every window so every window closes.
        auto run = [&](int bloomMode, int slices, int exactForget, std::vector<long long>& approxNew, std::vector<long long>& exactNew) {
            std::vector<Record> recs;
            for (int w = 0; w < 8; w++) {
                Record z; parseLine(std::to_string(w * 10 + 5) + ",z,y,80,6,1,0", z); recs.push_back(z);
                if (w == 0 || w == 2 || w == 6) { Record a; parseLine(std::to_string(w * 10 + 1) + ",a,b,80,6,1,0", a); recs.push_back(a); }
            }
            std::sort(recs.begin(), recs.end(), [](const Record& x, const Record& y) { return x.timestamp < y.timestamp; });
            EngineSettings s; s.windowSeconds = 10; s.memoryKB = 64; s.bloomMode = bloomMode; s.bloomSlices = slices; s.exactForget = exactForget;
            Engine e;
            engineBegin(e, s);
            approxNew.clear(); exactNew.clear();
            e.onWindow = [&](const Engine& en, size_t, size_t) {
                approxNew.push_back(cmsEstimate(en.cmsWinNew, "a"));
                exactNew.push_back(hashCount(en.winNew, "a"));
            };
            for (const Record& r : recs) engineProcess(e, r);
            engineEnd(e);
            engineFree(e);
        };
        std::vector<long long> an, en;
        run(BLOOM_SLIDING, 3, EXACT_NEVER, an, en);
        CHECK("Sliding Bloom (3 slices): new in window 0, remembered in window 2, forgotten by window 6",
              an.size() == 8 && an[0] == 1 && an[2] == 0 && an[6] == 1);
        CHECK("Exact side that never forgets: new only the first time", en[0] == 1 && en[2] == 0 && en[6] == 0);
        run(BLOOM_NEVER, 4, EXACT_WINDOW, an, en);
        CHECK("Exact forgetting every window: the same connection is new again in windows 2 and 6", en[0] == 1 && en[2] == 1 && en[6] == 1);
        run(BLOOM_NEVER, 4, EXACT_ROTATE, an, en);
        CHECK("Exact rotate (two tables): forgotten after two windows", en[0] == 1 && en[2] == 1 && en[6] == 1);
        std::vector<Record> pair2;
        for (int w = 0; w < 4; w++) { Record a; parseLine(std::to_string(w * 10 + 1) + ",a,b,80,6,1,0", a); pair2.push_back(a); }
        EngineSettings s2; s2.windowSeconds = 10; s2.exactForget = EXACT_ROTATE;
        Engine e2; engineBegin(e2, s2);
        std::vector<long long> rot;
        e2.onWindow = [&](const Engine& en2, size_t, size_t) { rot.push_back(hashCount(en2.winNew, "a")); };
        for (const Record& r : pair2) engineProcess(e2, r);
        engineEnd(e2); engineFree(e2);
        CHECK("Exact rotate: seen in the previous window means not new", rot.size() == 4 && rot[0] == 1 && rot[1] == 0 && rot[2] == 0 && rot[3] == 0);
        run(BLOOM_STABLE, 4, EXACT_NEVER, an, en);
        CHECK("Stable Bloom mode runs in the engine and reports the first contact as new", an.size() == 8 && an[0] == 1);
    }
    {
        std::vector<Record> recs = readAll("tc02_random_10000.csv");
        EngineSettings a; a.memoryKB = 8; a.windowSeconds = 60;
        EngineSettings c = a; c.cmsConservative = true;
        EngineResults ra, rc;
        runRecords(recs, a, ra); runRecords(recs, c, rc);
        CHECK("Conservative Count-Min never undercounts", rc.cmsUndercounts == 0);
        CHECK("Conservative Count-Min overcounts no more than the standard update", rc.cmsWeightedError <= ra.cmsWeightedError + 1e-12);
        EngineSettings sl = a; sl.bloomMode = BLOOM_SLIDING; sl.bloomSlices = 4;
        EngineSettings st = a; st.bloomMode = BLOOM_STABLE;
        EngineResults rs, rt;
        runRecords(recs, sl, rs); runRecords(recs, st, rt);
        CHECK("Sliding and Stable modes stay inside the same memory budget as the others",
              rs.approxBytes <= ra.approxBytes + 64 && rt.approxBytes <= ra.approxBytes + 64 && rs.approxBytes > 0 && rt.approxBytes > 0);
        CHECK("Mode names", bloomModeName(BLOOM_SLIDING) == "sliding" && bloomModeName(BLOOM_STABLE) == "stable" && exactForgetName(EXACT_WINDOW) == "window");
    }

    std::cout << "\n" << passed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}
