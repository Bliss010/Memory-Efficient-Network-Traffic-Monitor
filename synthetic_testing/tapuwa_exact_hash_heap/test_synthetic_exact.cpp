// Iteration 4: synthetic development tests for the original exact algorithms.
#include "exact.h"
#include <algorithm>
#include <chrono>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
using namespace std;
using Clock = chrono::steady_clock;
struct Record { string src, dst; };
int checks = 0, failures = 0;
void check(const string& name, bool passed) {
    ++checks;
    if (!passed) ++failures;
    cout << (passed ? "PASS " : "FAIL ") << name << '\n';
}
vector<Record> readCsv(const string& path) {
    ifstream in(path);
    string line;
    if (!getline(in, line)) throw runtime_error("Cannot open CSV: " + path);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line != "timestamp,src_ip,dst_ip,dst_port,protocol,bytes,label")
        throw runtime_error("Unexpected CSV header");
    vector<Record> records;
    while (getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        istringstream row(line);
        vector<string> fields;
        string field;
        while (getline(row, field, ',')) fields.push_back(field);
        if (fields.size() != 7 || fields[1].empty() || fields[2].empty())
            throw runtime_error("Invalid row " + to_string(records.size() + 2));
        records.push_back({fields[1], fields[2]});
    }
    return records;
}
vector<Entry> ranked(const map<string,int>& counts) {
    vector<Entry> out;
    for (const auto& kv : counts) out.push_back({kv.first, kv.second});
    sort(out.begin(), out.end(), [](const Entry& a, const Entry& b) {
        return a.count != b.count ? a.count > b.count : a.key < b.key;
    });
    return out;
}
bool checkTopK(const HashTable& table, const vector<Entry>& expected, int k) {
    vector<Entry> output(expected.size() + 1);
    int length = -1;
    table.topK(k, output.data(), length);
    int want = min(max(k, 0), static_cast<int>(expected.size()));
    if (length != want) return false;
    for (int i = 0; i < length; ++i)
        if (output[i].key != expected[i].key || output[i].count != expected[i].count) return false;
    return true;
}
bool checkCounts(const HashTable& table, const map<string,int>& reference, int n) {
    if (table.uniqueCount() != static_cast<int>(reference.size())) return false;
    long long total = 0;
    for (const auto& kv : reference) {
        int actual = table.hashCount(kv.first);
        if (actual != kv.second) return false;
        total += actual;
    }
    return total == n;
}
void edgeCases() {
    HashTable empty;
    check("empty table", empty.uniqueCount() == 0 && checkTopK(empty, {}, 10));
    HashTable collision(1);
    collision.hashUpdate("B"); collision.hashUpdate("A");
    collision.hashUpdate("B"); collision.hashUpdate("A");
    check("forced collision and repeated keys", collision.uniqueCount() == 2 &&
          collision.hashCount("A") == 2 && collision.hashCount("B") == 2);
    check("missing key", collision.hashCount("missing") == 0);
    auto expected = ranked({{"A",2},{"B",2}});
    check("alphabetical tie at cutoff", checkTopK(collision, expected, 1));
    HashTable reversed(1);
    reversed.hashUpdate("A"); reversed.hashUpdate("B");
    check("tie independent of insertion order", checkTopK(reversed, ranked({{"A",1},{"B",1}}), 1));
    check("zero k", checkTopK(collision, expected, 0));
    check("negative k", checkTopK(collision, expected, -1));
    check("oversized k", checkTopK(collision, expected, 10));
}
void testPrefix(const vector<Record>& records, int n, const string& folder,
                ofstream& summary, ofstream& top, ofstream& devices, ofstream& pairs) {
    HashTable deviceTable, pairTable;
    map<string,int> deviceRef, pairRef;
    int newConnections = 0, refNew = 0;
    bool firstSeenMatches = true;
    for (int i = 0; i < n; ++i) {
        const auto& r = records[i];
        string key = r.src + "->" + r.dst;
        bool first = pairTable.hashCount(key) == 0;
        bool refFirst = pairRef.emplace(key, 0).second;
        firstSeenMatches = firstSeenMatches && first == refFirst;
        newConnections += first;
        refNew += refFirst;
        deviceTable.hashUpdate(r.src);
        pairTable.hashUpdate(key);
        ++deviceRef[r.src]; ++pairRef[key];
    }
    cout << "\nSYNTHETIC CSV: first " << n << " records\n";
    check("all device counts and total", checkCounts(deviceTable, deviceRef, n));
    check("all connection counts and total", checkCounts(pairTable, pairRef, n));
    check("first-seen decisions on every record", firstSeenMatches && newConnections == refNew);
    check("missing source and pair", deviceTable.hashCount("missing") == 0 && pairTable.hashCount("missing") == 0);
    auto expected = ranked(deviceRef);
    for (int k : {1, 10, 100, 0, -1}) check("top-k against full sort: k=" + to_string(k), checkTopK(deviceTable, expected, k));
    check("all connection ranks", checkTopK(pairTable, ranked(pairRef), pairTable.uniqueCount()));
    // Actual heap output, not the reference sort.
    vector<Entry> result(10); int length = 0;
    deviceTable.topK(10, result.data(), length);
    for (int i = 0; i < length; ++i) {
        top << n << ',' << i+1 << ',' << result[i].key << ',' << result[i].count << '\n';
        cout << i+1 << ". " << result[i].key << " : " << result[i].count << '\n';
    }
    for (const auto& kv : deviceRef) devices << n << ',' << kv.first << ',' << deviceTable.hashCount(kv.first) << '\n';
    for (const auto& kv : pairRef) pairs << n << ',' << kv.first << ',' << pairTable.hashCount(kv.first) << '\n';
    // Time exact counting only: CSV parsing, reference validation and ranking excluded.
    // Fresh tables for each run; includes hashing, insertion, and first-seen lookup.
    double ms = 0; const int runs = 5;
    for (int j = 0; j < runs; ++j) {
        HashTable d, p;
        auto start = Clock::now();
        int fresh = 0;
        for (int i = 0; i < n; ++i) {
            string key = records[i].src + "->" + records[i].dst;
            d.hashUpdate(records[i].src);
            if (!p.hashCount(key)) ++fresh;
            p.hashUpdate(key);
        }
        auto stop = Clock::now();
        if (fresh != refNew || d.uniqueCount() != deviceTable.uniqueCount()) throw runtime_error("Benchmark mismatch");
        ms += chrono::duration<double,milli>(stop-start).count();
    }
    ms /= runs;
    summary << n << ',' << deviceTable.uniqueCount() << ',' << pairTable.uniqueCount() << ','
            << newConnections << ',' << n-newConnections << ',' << fixed << setprecision(6) << ms << ',' << ms*1e6/n << '\n';
    cout << "Distinct sources: " << deviceTable.uniqueCount() << "\nDistinct connections: " << pairTable.uniqueCount()
         << "\nFirst-seen connections: " << newConnections << "\nRepeat connections: " << n-newConnections << '\n';
    (void)folder;
}
int main(int argc, char** argv) {
    if (argc != 3) { cerr << "Usage: test_synthetic_exact input.csv results_directory\n"; return 2; }
    try {
        auto records = readCsv(argv[1]);
        if (records.size() != 100000) throw runtime_error("Expected 100,000 synthetic records");
        string folder = argv[2];
        ofstream summary(folder+"/synthetic_summary.csv"), top(folder+"/synthetic_top10.csv"),
                 devices(folder+"/synthetic_device_counts.csv"), pairs(folder+"/synthetic_connection_counts.csv");
        if (!summary || !top || !devices || !pairs) throw runtime_error("Cannot open output CSVs");
        summary << "records,unique_devices,unique_connections,new_connections,repeat_connections,mean_exact_update_ms,mean_ns_per_record\n";
        top << "records,rank,src_ip,count\n";
        devices << "records,src_ip,count\n";
        pairs << "records,connection,count\n";
        cout << "ITERATION 4 - SYNTHETIC DEVELOPMENT TESTING\n";
        edgeCases();
        for (int n : {1000,10000,100000}) testPrefix(records, n, folder, summary, top, devices, pairs);
        cout << "\nTotal checks: " << checks << "\nFailed checks: " << failures << '\n';
        return failures ? 1 : 0;
    } catch (const exception& e) { cerr << e.what() << '\n'; return 2; }
}
