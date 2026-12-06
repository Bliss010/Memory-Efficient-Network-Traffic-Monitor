#include "engine.h"
#include "min_heap.h"
#include "traffic_source.h"
#include <chrono>
#include <cmath>
#include <fstream>

std::string bloomModeName(int mode) {
    if (mode == BLOOM_NEVER) return "never";
    if (mode == BLOOM_RESET) return "reset";
    if (mode == BLOOM_SLIDING) return "sliding";
    if (mode == BLOOM_STABLE) return "stable";
    return "rotate";
}

std::string exactForgetName(int mode) {
    if (mode == EXACT_WINDOW) return "window";
    if (mode == EXACT_ROTATE) return "rotate";
    return "never";
}

// Memory of the structure that answers "is this connection new?" on the sketch side.
size_t connectionFilterBytes(const Engine& e) {
    if (e.s.bloomMode == BLOOM_STABLE) return sbMemoryBytes(e.stable);
    if (e.s.bloomMode == BLOOM_SLIDING) {
        size_t sum = 0;
        for (const BloomFilter& f : e.slices) sum += bloomMemoryBytes(f);
        return sum;
    }
    return bloomMemoryBytes(e.bloomA) + bloomMemoryBytes(e.bloomB);
}

double currentBloomFill(const Engine& e) {
    if (!e.s.runApprox) return 0.0;
    if (e.s.bloomMode == BLOOM_STABLE) return sbFillRatio(e.stable);
    if (e.s.bloomMode == BLOOM_SLIDING) return e.slices.empty() ? 0.0 : bloomFillRatio(e.slices[e.sliceCur]);
    return e.bloomCur ? bloomFillRatio(*e.bloomCur) : 0.0;
}

// Count-Min update, standard or conservative.
static inline void cmsAdd(const Engine& e, CountMinSketch& cms, const std::string& key, unsigned int amount = 1) {
    if (e.s.cmsConservative) cmsUpdateConservative(cms, key, amount);
    else cmsUpdate(cms, key, amount);
}

static long kb(long bytes) { return bytes / 1024 > 0 ? bytes / 1024 : 1; }

bool engineBegin(Engine& e, const EngineSettings& s) {
    if (s.memoryKB < 8 || s.k < 1 || s.windowSeconds <= 0 || s.scanThreshold < 0 ||
        s.floodThreshold < 0 || s.candidates < 1)
        return false;
    e.s = s;
    e.r = EngineResults();
    e.started = false;
    e.windowIndex = 0;
    e.windowFlows = e.windowAttackFlows = 0;

    ExactTable* tables[] = {&e.devices, &e.pairs, &e.pairsPrev, &e.winNew, &e.winFlows, &e.winBytes, &e.winPorts,
                            &e.winPortCount, &e.winAttackers, &e.winNormal, &e.allAttackers, &e.alertedE,
                            &e.alertedA, &e.caughtE, &e.caughtA, &e.falseE, &e.falseA};
    for (ExactTable* t : tables) tableInit(*t, 1024);
    tableInit(e.allowed, 64);
    for (const std::string& ip : s.allowList) hashUpdate(e.allowed, ip);
    e.latestTime = 0;

    if (s.runApprox) {
        // Memory split of the budget: 40% connection Bloom filter(s), 20% device sketch,
        // 10% each for the per-window flow, new-connection, and byte sketches,
        // 5% each for the per-window port Bloom filter and port-count sketch.
        long budget = s.memoryKB * 1024;
        cmsInit(e.cmsDevices, kb(budget / 5), 4, s.seed);
        cmsInit(e.cmsWinFlows, kb(budget / 10), 4, s.seed ? s.seed + 1 : 0);
        cmsInit(e.cmsWinNew, kb(budget / 10), 4, s.seed ? s.seed + 2 : 0);
        cmsInit(e.cmsWinBytes, kb(budget / 10), 4, s.seed ? s.seed + 3 : 0);
        cmsInit(e.cmsWinPorts, kb(budget / 20), 4, s.seed ? s.seed + 4 : 0);
        bloomInit(e.bloomPorts, static_cast<size_t>(budget / 20), 4, s.seed ? s.seed + 5 : 0);
        topkInit(e.topDevices, s.k);
        topkInit(e.candNew, s.candidates);
        topkInit(e.candFlows, s.candidates);
        size_t bloomBytes = static_cast<size_t>(budget * 2 / 5);
        if (s.bloomMode == BLOOM_ROTATE) {
            bloomInit(e.bloomA, bloomBytes / 2, 4, s.seed ? s.seed + 6 : 0);
            bloomInit(e.bloomB, bloomBytes / 2, 4, s.seed ? s.seed + 6 : 0);
        } else if (s.bloomMode == BLOOM_SLIDING) {
            if (s.bloomSlices < 2) return false;
            e.slices.assign(static_cast<size_t>(s.bloomSlices), BloomFilter());
            for (BloomFilter& f : e.slices) bloomInit(f, bloomBytes / s.bloomSlices, 4, s.seed ? s.seed + 6 : 0);
            e.sliceCur = 0;
            bloomInit(e.bloomA, 64, 4);                  // unused placeholder
        } else if (s.bloomMode == BLOOM_STABLE) {
            if (!sbInit(e.stable, bloomBytes, 4, s.seed ? s.seed + 6 : 0)) return false;
            bloomInit(e.bloomA, 64, 4);                  // unused placeholder
        } else {
            bloomInit(e.bloomA, bloomBytes, 4, s.seed ? s.seed + 6 : 0);
        }
        e.bloomCur = &e.bloomA;
        e.bloomPrev = (s.bloomMode == BLOOM_ROTATE) ? &e.bloomB : nullptr;
    }
    return true;
}

// Adds an alert once per device per window (merging the two reasons).
static bool parseIpv4(const std::string& s, unsigned int& out) {
    unsigned int parts[4];
    int count = 0;
    long value = -1;
    for (size_t i = 0; i <= s.size(); i++) {
        char c = i < s.size() ? s[i] : '.';
        if (c >= '0' && c <= '9') {
            value = (value < 0 ? 0 : value) * 10 + (c - '0');
            if (value > 255) return false;
        } else if (c == '.') {
            if (value < 0 || count == 4) return false;
            parts[count++] = static_cast<unsigned int>(value);
            value = -1;
        } else {
            return false;
        }
    }
    if (count != 4) return false;
    out = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return true;
}

static int hexValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Splits at ':' and fills up to `max` 16-bit groups; a part with a '.' is an embedded IPv4 (two groups).
static bool ipv6Groups(const std::string& s, std::vector<unsigned int>& groups, bool allowIpv4Tail) {
    if (s.empty()) return true;
    size_t start = 0;
    while (true) {
        size_t colon = s.find(':', start);
        std::string part = s.substr(start, colon == std::string::npos ? std::string::npos : colon - start);
        if (colon == std::string::npos && allowIpv4Tail && part.find('.') != std::string::npos) {
            unsigned int v4;
            if (!parseIpv4(part, v4)) return false;
            groups.push_back(v4 >> 16);
            groups.push_back(v4 & 0xFFFF);
            return true;
        }
        if (part.empty() || part.size() > 4) return false;
        unsigned int g = 0;
        for (char ch : part) { int v = hexValue(ch); if (v < 0) return false; g = g * 16 + static_cast<unsigned int>(v); }
        groups.push_back(g);
        if (colon == std::string::npos) return true;
        start = colon + 1;
    }
}

bool parseIpv6(const std::string& s, unsigned char out[16]) {
    if (s.find(':') == std::string::npos || s.size() > 45) return false;
    size_t dbl = s.find("::");
    if (dbl != std::string::npos && s.find("::", dbl + 1) != std::string::npos) return false;   // "::" only once
    std::vector<unsigned int> head, tail;
    if (dbl == std::string::npos) {
        if (!ipv6Groups(s, head, true) || head.size() != 8) return false;
    } else {
        std::string left = s.substr(0, dbl), right = s.substr(dbl + 2);
        if (!ipv6Groups(left, head, false) || !ipv6Groups(right, tail, true)) return false;
        if (head.size() + tail.size() > 7) return false;      // "::" stands for at least one zero group
    }
    std::vector<unsigned int> all(head);
    all.resize(8 - tail.size(), 0);
    all.insert(all.end(), tail.begin(), tail.end());
    for (int i = 0; i < 8; i++) { out[2 * i] = static_cast<unsigned char>(all[i] >> 8); out[2 * i + 1] = static_cast<unsigned char>(all[i] & 0xFF); }
    return true;
}

static bool inPrefix6(const unsigned char a[16], const unsigned char net[16], int prefix) {
    int full = prefix / 8, rest = prefix % 8;
    for (int i = 0; i < full; i++) if (a[i] != net[i]) return false;
    if (rest == 0) return true;
    unsigned char m = static_cast<unsigned char>(0xFF << (8 - rest));
    return (a[full] & m) == (net[full] & m);
}

bool parseIpNet(const std::string& text, IpNet& out) {
    if (text.find(':') != std::string::npos) {            // IPv6 network
        size_t slash6 = text.find('/');
        int len = 128;
        if (slash6 != std::string::npos) {
            std::string l = text.substr(slash6 + 1);
            if (l.empty() || l.size() > 3) return false;
            for (char ch : l) if (ch < '0' || ch > '9') return false;
            len = std::stoi(l);
            if (len > 128) return false;
        }
        unsigned char a6[16];
        if (!parseIpv6(text.substr(0, slash6), a6)) return false;
        out = IpNet{};
        out.v6 = true;
        out.prefix6 = len;
        for (int i = 0; i < 16; i++) out.address6[i] = a6[i];
        int full = len / 8, rest = len % 8;                // clear the host bits, like the IPv4 mask
        for (int i = (rest ? full + 1 : full); i < 16; i++) out.address6[i] = 0;
        if (rest) out.address6[full] &= static_cast<unsigned char>(0xFF << (8 - rest));
        return true;
    }
    size_t slash = text.find('/');
    std::string addr = text.substr(0, slash);
    int len = 32;
    if (slash != std::string::npos) {
        std::string l = text.substr(slash + 1);
        if (l.empty() || l.size() > 2) return false;
        for (char c : l) if (c < '0' || c > '9') return false;
        len = std::stoi(l);
        if (len > 32) return false;
    }
    unsigned int a;
    if (!parseIpv4(addr, a)) return false;
    out.mask = len == 0 ? 0u : (0xFFFFFFFFu << (32 - len));
    out.address = a & out.mask;
    return true;
}

bool parseIpNets(const std::string& text, std::vector<IpNet>& out) {
    size_t start = 0;
    while (start <= text.size()) {
        size_t comma = text.find(',', start);
        std::string item = text.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
        IpNet n;
        if (!parseIpNet(item, n)) return false;
        out.push_back(n);
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    return !out.empty();
}

bool inNetworks(const std::string& ip, const std::vector<IpNet>& nets) {
    if (ip.find(':') != std::string::npos) {               // IPv6 address: compare with IPv6 networks only
        unsigned char a6[16];
        if (!parseIpv6(ip, a6)) return false;
        for (const IpNet& n : nets)
            if (n.v6 && inPrefix6(a6, n.address6, n.prefix6)) return true;
        return false;
    }
    unsigned int a;
    if (!parseIpv4(ip, a)) return false;
    for (const IpNet& n : nets)
        if (!n.v6 && (a & n.mask) == n.address) return true;
    return false;
}

static void addAlert(Engine& e, std::vector<Alert>& list, ExactTable& alerted,
                     const std::string& ip, const std::string& reason, long value) {
    // Analyst filters: only devices on the monitored network, with enough traffic to judge.
    if (!e.s.localNets.empty() && !inNetworks(ip, e.s.localNets)) return;
    if (e.allowed.size > 0 && hashCount(e.allowed, ip) > 0) return;
    if (e.s.minFlows > 1) {
        long flows = e.s.runExact ? hashCount(e.winFlows, ip) : static_cast<long>(cmsEstimate(e.cmsWinFlows, ip));
        if (flows < e.s.minFlows) return;
    }
    long index = hashCount(alerted, ip);
    if (index > 0) {
        Alert& a = list[index - 1];
        if (a.reason != reason) a.reason = "scan+flood";
        if (reason == "scan") a.value = value;
        return;
    }
    bool attacker = hashCount(e.winAttackers, ip) > 0;
    bool normal = !attacker && hashCount(e.winNormal, ip) > 0;
    Alert a{e.windowIndex, e.windowStart, ip, reason, value, attacker, normal};
    if (&list == &e.r.exactAlerts) {                // evidence from the exact tables
        a.flows = hashCount(e.winFlows, ip);
        a.newConnections = hashCount(e.winNew, ip);
        a.ports = hashCount(e.winPortCount, ip);
        a.bytes = hashCount(e.winBytes, ip);
    } else if (e.s.runApprox) {                     // evidence from the sketches
        a.flows = cmsEstimate(e.cmsWinFlows, ip);
        a.newConnections = cmsEstimate(e.cmsWinNew, ip);
        a.ports = cmsEstimate(e.cmsWinPorts, ip);
        a.bytes = cmsEstimate(e.cmsWinBytes, ip);
    }
    list.push_back(a);
    hashUpdate(alerted, ip, static_cast<long>(list.size()));
}

// detectSpike + matchLabels for one closed window.
static void closeWindow(Engine& e) {
    WindowSummary w{e.windowIndex, e.windowStart, e.windowFlows, e.windowAttackFlows,
                    static_cast<int>(e.winAttackers.size), 0, 0, 0, 0, 0.0};
    size_t exactStart = e.r.exactAlerts.size(), approxStart = e.r.approxAlerts.size();

    if (e.s.treeExact != nullptr || e.s.treeApprox != nullptr) {
        // Decision-tree detection: one prediction per device seen in this window
        tableForEach(e.winFlows, [&](const std::string& ip, long flows) {
            Sample smp;
            if (e.s.treeExact != nullptr && e.s.runExact) {
                featuresFromCounts(flows, hashCount(e.winNew, ip), hashCount(e.winBytes, ip), hashCount(e.winPortCount, ip), smp.x);
                if (predict(*e.s.treeExact, smp)) addAlert(e, e.r.exactAlerts, e.alertedE, ip, "tree", flows);
            }
            if (e.s.treeApprox != nullptr && e.s.runApprox) {
                long f = cmsEstimate(e.cmsWinFlows, ip);
                featuresFromCounts(f, cmsEstimate(e.cmsWinNew, ip), cmsEstimate(e.cmsWinBytes, ip), cmsEstimate(e.cmsWinPorts, ip), smp.x);
                if (predict(*e.s.treeApprox, smp)) addAlert(e, e.r.approxAlerts, e.alertedA, ip, "tree", f);
            }
        });
        if (e.s.runApprox) w.bloomFill = currentBloomFill(e);
    } else {                                   // fixed thresholds
        if (e.s.runExact) {
            tableForEach(e.winNew, [&](const std::string& ip, long n) {
                if (n > e.s.scanThreshold) addAlert(e, e.r.exactAlerts, e.alertedE, ip, "scan", n);
            });
            tableForEach(e.winFlows, [&](const std::string& ip, long n) {
                if (n > e.s.floodThreshold) addAlert(e, e.r.exactAlerts, e.alertedE, ip, "flood", n);
            });
        }
        if (e.s.runApprox) {
            for (int i = 0; i < e.candNew.size; i++)
                if (e.candNew.items[i].count > e.s.scanThreshold)
                    addAlert(e, e.r.approxAlerts, e.alertedA, e.candNew.items[i].ip, "scan",
                             e.candNew.items[i].count);
            for (int i = 0; i < e.candFlows.size; i++)
                if (e.candFlows.items[i].count > e.s.floodThreshold)
                    addAlert(e, e.r.approxAlerts, e.alertedA, e.candFlows.items[i].ip, "flood",
                             e.candFlows.items[i].count);
            }
    }

    if (e.s.evaluate) {
        auto score = [&](std::vector<Alert>& list, size_t start, Detection& d, ExactTable& caught,
                         ExactTable& falseHosts, int& alerts, int& correct) {
            for (size_t i = start; i < list.size(); i++) {
                alerts++;
                if (list[i].isAttacker) { correct++; d.tp++; hashUpdate(caught, list[i].ip); }
                else if (list[i].isKnownNormal) { d.fp++; hashUpdate(falseHosts, list[i].ip); }
                // alerts on unverified (background) devices are not scored
            }
            d.fn += w.attackersActive - correct;
        };
        if (e.s.runExact) score(e.r.exactAlerts, exactStart, e.r.exact, e.caughtE, e.falseE, w.exactAlerts, w.exactCorrect);
        if (e.s.runApprox) score(e.r.approxAlerts, approxStart, e.r.approx, e.caughtA, e.falseA, w.approxAlerts, w.approxCorrect);
    }
    if (e.s.runApprox) w.bloomFill = currentBloomFill(e);   // how full the current filter is
    e.r.windowList.push_back(w);

    // One feature row per device seen in this window (exact values and sketch estimates)
    if (e.s.featuresOut != nullptr && e.s.runExact) {
        std::ostream& o = *e.s.featuresOut;
        tableForEach(e.winFlows, [&](const std::string& ip, long flows) {
            int truth = hashCount(e.winAttackers, ip) > 0 ? 1 : (hashCount(e.winNormal, ip) > 0 ? 0 : 2);
            if (truth == 2 && e.s.featuresLabeledOnly) return;
            o << e.windowIndex << ',' << ip << ',' << truth << ','
              << flows << ',' << hashCount(e.winNew, ip) << ',' << hashCount(e.winBytes, ip) << ','
              << hashCount(e.winPortCount, ip);
            if (e.s.runApprox)
                o << ',' << cmsEstimate(e.cmsWinFlows, ip) << ',' << cmsEstimate(e.cmsWinNew, ip) << ','
                  << cmsEstimate(e.cmsWinBytes, ip) << ',' << cmsEstimate(e.cmsWinPorts, ip);
            else
                o << ",0,0,0,0";
            o << '\n';
        });
    }

    if (e.onWindow) e.onWindow(e, exactStart, approxStart);

    if (e.s.runExact) {
        size_t bytes = tableMemoryBytes(e.devices) + tableMemoryBytes(e.pairs) +
                       (e.s.exactForget == EXACT_ROTATE ? tableMemoryBytes(e.pairsPrev) : 0) +
                       tableMemoryBytes(e.winNew) + tableMemoryBytes(e.winFlows) +
                       tableMemoryBytes(e.winBytes) + tableMemoryBytes(e.winPorts) +
                       tableMemoryBytes(e.winPortCount);
        if (bytes > e.r.exactPeakBytes) e.r.exactPeakBytes = bytes;
        tableClear(e.winNew);
        if (e.s.exactForget == EXACT_WINDOW) {
            tableClear(e.pairs);                         // exact side forgets every window
        } else if (e.s.exactForget == EXACT_ROTATE) {
            std::swap(e.pairs, e.pairsPrev);             // keep the last window, forget the one before
            tableClear(e.pairs);
        }
        tableClear(e.winFlows);
        tableClear(e.winBytes);
        tableClear(e.winPorts);
        tableClear(e.winPortCount);
    }
    if (e.s.runApprox) {
        cmsClear(e.cmsWinNew);
        cmsClear(e.cmsWinFlows);
        cmsClear(e.cmsWinBytes);
        cmsClear(e.cmsWinPorts);
        bloomClear(e.bloomPorts);
        e.candNew.size = 0;
        e.candFlows.size = 0;
        if (e.s.bloomMode == BLOOM_RESET) {
            bloomClear(*e.bloomCur);
        } else if (e.s.bloomMode == BLOOM_SLIDING) {
            e.sliceCur = (e.sliceCur + 1) % e.slices.size();   // the oldest slice becomes the new current one
            bloomClear(e.slices[e.sliceCur]);
        } else if (e.s.bloomMode == BLOOM_ROTATE) {
            BloomFilter* old = e.bloomPrev;   // forget the oldest window
            e.bloomPrev = e.bloomCur;
            e.bloomCur = old;
            bloomClear(*e.bloomCur);
        }
    }
    tableClear(e.winAttackers);
    tableClear(e.winNormal);
    tableClear(e.alertedE);
    tableClear(e.alertedA);
    e.windowFlows = e.windowAttackFlows = 0;
    e.windowIndex++;
    if (!e.s.keepHistory) {                 // live mode: memory must not grow with alerts
        e.r.windowList.clear();
        e.r.exactAlerts.clear();
        e.r.approxAlerts.clear();
    }
}

void engineProcess(Engine& e, const Record& rec) {
    if (!e.started) {
        e.windowStart = std::floor(rec.timestamp) - e.s.windowOffset;   // offset shifts every window boundary
        e.latestTime = rec.timestamp;
        e.started = true;
    }
    if (rec.timestamp < e.latestTime) e.r.outOfOrder++;     // earlier than the record just before it
    e.latestTime = rec.timestamp;
    if (rec.timestamp >= e.windowStart + e.s.windowSeconds) {
        if (e.windowFlows > 0) closeWindow(e);              // never close a window that has no records
        double gap = rec.timestamp - e.windowStart;
        long skip = static_cast<long>(gap / e.s.windowSeconds);   // jump over empty time
        if (skip < 1) skip = 1;                             // rounding can make gap / window just under 1
        e.windowStart += skip * e.s.windowSeconds;
        while (rec.timestamp >= e.windowStart + e.s.windowSeconds) e.windowStart += e.s.windowSeconds;
    }

    e.r.records++;
    e.windowFlows++;
    int label = rec.label;
    if (label != 2 && !e.s.truthNets.empty() && !inNetworks(rec.src, e.s.truthNets))
        label = 2;                          // ground truth only inside the labeled network
    if (e.s.evaluate && label == 1) {
        e.r.attackFlows++;
        e.windowAttackFlows++;
        hashUpdate(e.winAttackers, rec.src);
        hashUpdate(e.allAttackers, rec.src);
    } else if (e.s.evaluate && label == 0) {
        hashUpdate(e.winNormal, rec.src);
    }

    const std::string pairKey = rec.src + "|" + rec.dst;
    const std::string portKey = rec.src + "#" + std::to_string(rec.dstPort);
    bool newExact = false, newApprox = false;

    if (e.s.runExact) {
        hashUpdate(e.devices, rec.src);
        const bool inCurrent = hashHasPair(e.pairs, pairKey);
        newExact = !inCurrent && !(e.s.exactForget == EXACT_ROTATE && hashHasPair(e.pairsPrev, pairKey));
        if (!inCurrent) hashAddPair(e.pairs, pairKey);     // also refreshes a connection seen only last window
        hashUpdate(e.winFlows, rec.src);
        if (newExact) hashUpdate(e.winNew, rec.src);
        hashUpdate(e.winBytes, rec.src, rec.bytes);
        if (!hashHasPair(e.winPorts, portKey)) {       // first time this device uses this port in the window
            hashAddPair(e.winPorts, portKey);
            hashUpdate(e.winPortCount, rec.src);
        }
    }

    if (e.s.runApprox) {
        cmsAdd(e, e.cmsDevices, rec.src);
        topkUpdate(e.topDevices, rec.src, cmsEstimate(e.cmsDevices, rec.src));

        if (e.s.bloomMode == BLOOM_SLIDING) {
            bool seen = false;
            for (const BloomFilter& f : e.slices) if (bloomContains(f, pairKey)) { seen = true; break; }
            newApprox = !seen;
            if (!bloomContains(e.slices[e.sliceCur], pairKey)) bloomInsert(e.slices[e.sliceCur], pairKey);
        } else if (e.s.bloomMode == BLOOM_STABLE) {
            newApprox = !sbContains(e.stable, pairKey);
            sbInsert(e.stable, pairKey);                 // every arrival is inserted (refreshes the key)
        } else {
            bool seen = bloomContains(*e.bloomCur, pairKey) ||
                        (e.bloomPrev != nullptr && bloomContains(*e.bloomPrev, pairKey));
            newApprox = !seen;
            if (!bloomContains(*e.bloomCur, pairKey)) bloomInsert(*e.bloomCur, pairKey);
        }

        cmsAdd(e, e.cmsWinFlows, rec.src);
        topkUpdate(e.candFlows, rec.src, cmsEstimate(e.cmsWinFlows, rec.src));
        unsigned long long b = static_cast<unsigned long long>(rec.bytes);
        cmsAdd(e, e.cmsWinBytes, rec.src, b > 4000000000ULL ? 4000000000u : static_cast<unsigned int>(b));
        if (!bloomContains(e.bloomPorts, portKey)) {
            bloomInsert(e.bloomPorts, portKey);
            cmsAdd(e, e.cmsWinPorts, rec.src);
        }
        if (newApprox) {
            cmsAdd(e, e.cmsWinNew, rec.src);
            topkUpdate(e.candNew, rec.src, cmsEstimate(e.cmsWinNew, rec.src));
        }
    }

    if (e.s.evaluate && e.s.runExact && e.s.runApprox && newExact) {
        e.r.trulyNewConnections++;
        if (!newApprox) e.r.bloomMissedNew++;
    }
}

void engineEnd(Engine& e) {
    if (e.started) closeWindow(e);
    e.r.windows = e.windowIndex;
    e.r.totalAttackers = static_cast<int>(e.allAttackers.size);
    e.r.exact.hostsCaught = static_cast<int>(e.caughtE.size);
    e.r.exact.falseHosts = static_cast<int>(e.falseE.size);
    e.r.approx.hostsCaught = static_cast<int>(e.caughtA.size);
    e.r.approx.falseHosts = static_cast<int>(e.falseA.size);

    if (e.s.runExact) {
        std::vector<DeviceCount> top(e.s.k);
        int n = heapTopK(e.devices, e.s.k, top.data());
        top.resize(n);
        e.r.topExact = top;
    }
    if (e.s.runApprox) {
        std::vector<DeviceCount> top(e.topDevices.size);
        int n = topkSorted(e.topDevices, top.data());
        top.resize(n);
        e.r.topApprox = top;
        e.r.approxBytes = cmsMemoryBytes(e.cmsDevices) + cmsMemoryBytes(e.cmsWinNew) +
                          cmsMemoryBytes(e.cmsWinFlows) + cmsMemoryBytes(e.cmsWinBytes) +
                          cmsMemoryBytes(e.cmsWinPorts) + bloomMemoryBytes(e.bloomPorts) +
                          connectionFilterBytes(e) + topkMemoryBytes(e.topDevices) +
                          topkMemoryBytes(e.candNew) + topkMemoryBytes(e.candFlows);
    }
    if (e.s.evaluate && e.s.runExact && e.s.runApprox) {
        double sum = 0, over = 0, total = 0;
        long n = 0;
        tableForEach(e.devices, [&](const std::string& ip, long truth) {
            long est = cmsEstimate(e.cmsDevices, ip);
            sum += double(est - truth) / truth;
            over += double(est - truth);
            total += double(truth);
            if (est - truth > e.r.cmsMaxOvercount) e.r.cmsMaxOvercount = est - truth;
            if (est < truth) e.r.cmsUndercounts++;
            n++;
        });
        e.r.cmsAverageRelativeError = n ? sum / n : 0;
        e.r.cmsWeightedError = total > 0 ? over / total : 0;
        for (const DeviceCount& a : e.r.topApprox)
            for (const DeviceCount& x : e.r.topExact)
                if (a.ip == x.ip) { e.r.topkMatches++; break; }
    }
}

void engineFree(Engine& e) {
    ExactTable* tables[] = {&e.devices, &e.pairs, &e.pairsPrev, &e.winNew, &e.winFlows, &e.winBytes, &e.winPorts,
                            &e.winPortCount, &e.winAttackers, &e.winNormal, &e.allAttackers, &e.alertedE,
                            &e.alertedA, &e.caughtE, &e.caughtA, &e.falseE, &e.falseA};
    for (ExactTable* t : tables) tableFree(*t);
    tableFree(e.allowed);
    cmsFree(e.cmsDevices); cmsFree(e.cmsWinNew); cmsFree(e.cmsWinFlows); cmsFree(e.cmsWinBytes); cmsFree(e.cmsWinPorts);
    bloomFree(e.bloomPorts);
    topkFree(e.topDevices); topkFree(e.candNew); topkFree(e.candFlows);
    bloomFree(e.bloomA); bloomFree(e.bloomB);
    for (BloomFilter& f : e.slices) bloomFree(f);
    e.slices.clear();
}

bool runFile(const std::string& path, const EngineSettings& s, EngineResults& out,
             long& badLines, std::string& error) {
    std::ifstream in(path);
    if (!in) { error = "File not found: " + path; return false; }
    Engine e;
    if (!engineBegin(e, s)) { error = "Invalid settings"; return false; }
    auto t0 = std::chrono::steady_clock::now();
    std::string line;
    badLines = 0;
    bool first = true;
    Record rec;
    while (std::getline(in, line)) {
        if (first) { first = false; if (line.rfind("timestamp", 0) == 0) continue; }
        if (line.empty() || !parseLine(line, rec)) { badLines++; continue; }
        engineProcess(e, rec);
    }
    engineEnd(e);
    e.r.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    out = e.r;
    engineFree(e);
    if (out.records == 0) { error = "No records"; return false; }
    return true;
}

bool loadRecords(const std::string& path, std::vector<Record>& recs, long& badLines) {
    std::ifstream in(path);
    if (!in) return false;
    std::string line;
    badLines = 0;
    bool first = true;
    Record rec;
    while (std::getline(in, line)) {
        if (first) { first = false; if (line.rfind("timestamp", 0) == 0) continue; }
        if (line.empty() || !parseLine(line, rec)) { badLines++; continue; }
        recs.push_back(rec);
    }
    return true;
}

void runRecords(const std::vector<Record>& recs, const EngineSettings& s, EngineResults& out) {
    Engine e;
    engineBegin(e, s);
    auto t0 = std::chrono::steady_clock::now();
    for (const Record& rec : recs) engineProcess(e, rec);
    engineEnd(e);
    e.r.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    out = e.r;
    engineFree(e);
}

long runSource(Engine& e, TrafficSource& src) {
    Record rec;
    long n = 0;
    auto t0 = std::chrono::steady_clock::now();
    while (src.next(rec)) {
        engineProcess(e, rec);
        n++;
    }
    engineEnd(e);
    e.r.seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return n;
}
