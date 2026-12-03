#include "export.h"
#include <fstream>
#include <iomanip>
#include <sstream>

static std::string pct(double x) {
    std::ostringstream o;
    o << std::fixed << std::setprecision(1) << 100 * x << "%";
    return o.str();
}

void printSummary(std::ostream& out, const EngineSettings& s, const EngineResults& r) {
    out << std::fixed;
    out << "\n=== Run summary ===\n";
    out << "Records: " << r.records << "   attack flows: " << r.attackFlows
        << "   infected hosts: " << r.totalAttackers << "   windows: " << r.windows
        << " (" << s.windowSeconds << " s each)\n";
    if (s.treeExact || s.treeApprox)
        out << "Settings: memory " << s.memoryKB << " KB, alerts from decision trees, Bloom " << bloomModeName(s.bloomMode) << "\n";
    else
        out << "Settings: memory " << s.memoryKB << " KB, scan > " << s.scanThreshold
            << " new connections, flood > " << s.floodThreshold << " flows, Bloom "
            << bloomModeName(s.bloomMode) << "\n";
    out << "Run time: " << std::setprecision(2) << r.seconds << " s\n";

    auto printTop = [&](const char* name, const std::vector<DeviceCount>& top) {
        out << "\nTop " << top.size() << " devices (" << name << ")\n";
        for (size_t i = 0; i < top.size(); i++)
            out << "  " << std::setw(2) << i + 1 << "  " << std::left << std::setw(18)
                << top[i].ip << std::right << top[i].count << "\n";
    };
    if (s.runExact) printTop("exact", r.topExact);
    if (s.runApprox) printTop("approximate", r.topApprox);

    auto printDet = [&](const char* name, const Detection& d) {
        out << std::setprecision(3);
        out << "  " << std::left << std::setw(12) << name << std::right << "precision "
            << d.precision() << "  recall " << d.recall() << "  F1 " << d.f1()
            << "   infected hosts caught " << d.hostsCaught << "/" << r.totalAttackers
            << "   false-alarm hosts " << d.falseHosts << "\n";
    };
    if (s.evaluate) {
        out << "\nDetection (per device per window, against labels)\n";
        if (s.runExact) printDet("exact", r.exact);
        if (s.runApprox) printDet("approximate", r.approx);
    }
    out << "\nMemory\n";
    out << std::setprecision(2);
    if (s.runExact) out << "  exact (peak):  " << r.exactPeakBytes << " bytes (" << r.exactPeakBytes / 1e6 << " MB)\n";
    if (s.runApprox) out << "  approximate:   " << r.approxBytes << " bytes (" << std::setprecision(0) << r.approxBytes / 1e3 << " KB, fixed)\n" << std::setprecision(2);
    if (s.runExact && s.runApprox && r.approxBytes > 0)
        out << "  the sketches use " << double(r.exactPeakBytes) / r.approxBytes << " times less memory\n";
    if (s.evaluate && s.runExact && s.runApprox) {
        out << std::setprecision(4);
        out << "\nApproximate vs exact\n";
        out << "  Count-Min weighted error (total overcount / total count): " << pct(r.cmsWeightedError)
            << "   biggest overcount: " << r.cmsMaxOvercount << "   undercounts: " << r.cmsUndercounts << "\n";
        out << "  Count-Min average relative error per device: " << r.cmsAverageRelativeError;
        if (r.cmsAverageRelativeError > 1) out << "  (large because most devices have only 1-2 flows)";
        out << "\n";
        out << "  Top-" << s.k << " devices matching exact: " << r.topkMatches << "/" << r.topExact.size() << "\n";
        double missed = r.trulyNewConnections ? double(r.bloomMissedNew) / r.trulyNewConnections : 0;
        out << "  New connections the Bloom filter wrongly called \"seen\": " << r.bloomMissedNew
            << " of " << r.trulyNewConnections << " (" << pct(missed) << ")\n";
    }
}

bool saveResults(const std::string& folder, const EngineResults& r, std::ostream& err) {
    std::ofstream top(folder + "/topk.csv");
    std::ofstream alerts(folder + "/alerts.csv");
    if (!top || !alerts) { err << "Could not write to folder " << folder << "\n"; return false; }
    top << "side,rank,ip,count\n";
    for (size_t i = 0; i < r.topExact.size(); i++) top << "exact," << i + 1 << "," << r.topExact[i].ip << "," << r.topExact[i].count << "\n";
    for (size_t i = 0; i < r.topApprox.size(); i++) top << "approximate," << i + 1 << "," << r.topApprox[i].ip << "," << r.topApprox[i].count << "\n";
    alerts << "side,window,time,ip,reason,value,is_attacker\n";
    for (const Alert& a : r.exactAlerts) alerts << "exact," << a.window << "," << std::fixed << a.time << "," << a.ip << "," << a.reason << "," << a.value << "," << a.isAttacker << "\n";
    for (const Alert& a : r.approxAlerts) alerts << "approximate," << a.window << "," << std::fixed << a.time << "," << a.ip << "," << a.reason << "," << a.value << "," << a.isAttacker << "\n";
    return true;
}

static void writeDetection(std::ostream& o, const Detection& d) {
    o << "{\"tp\":" << d.tp << ",\"fp\":" << d.fp << ",\"fn\":" << d.fn << ",\"precision\":" << d.precision()
      << ",\"recall\":" << d.recall() << ",\"f1\":" << d.f1() << ",\"hostsCaught\":" << d.hostsCaught
      << ",\"falseHosts\":" << d.falseHosts << "}";
}

static void writeTop(std::ostream& o, const std::vector<DeviceCount>& top) {
    o << "[";
    for (size_t i = 0; i < top.size(); i++) o << (i ? "," : "") << "{\"ip\":\"" << top[i].ip << "\",\"count\":" << top[i].count << "}";
    o << "]";
}

static void writeAlerts(std::ostream& o, const std::vector<Alert>& list) {
    o << "[";
    for (size_t i = 0; i < list.size(); i++) {
        const Alert& a = list[i];
        o << (i ? "," : "") << "[" << a.window << ",\"" << a.ip << "\",\"" << a.reason << "\"," << a.value << "," << (a.isAttacker ? 1 : 0) << "]";
    }
    o << "]";
}

bool saveDashboardJson(const std::string& path, const std::string& dataset,
                       const EngineSettings& s, const EngineResults& r, std::ostream& err) {
    std::ofstream o(path);
    if (!o) { err << "Could not write " << path << "\n"; return false; }
    writeDashboardJson(o, dataset, s, r);
    return true;
}

void writeDashboardJson(std::ostream& o, const std::string& dataset, const EngineSettings& s, const EngineResults& r) {
    o << std::setprecision(6);
    o << "{\"dataset\":\"" << dataset << "\",";
    o << "\"settings\":{\"memoryKB\":" << s.memoryKB << ",\"k\":" << s.k << ",\"scanThreshold\":" << s.scanThreshold
      << ",\"floodThreshold\":" << s.floodThreshold << ",\"windowSeconds\":" << s.windowSeconds
      << ",\"bloomMode\":\"" << bloomModeName(s.bloomMode) << "\",\"detector\":\""
      << ((s.treeExact || s.treeApprox) ? "decision tree" : "thresholds") << "\"},";
    o << "\"summary\":{\"records\":" << r.records << ",\"attackFlows\":" << r.attackFlows
      << ",\"totalAttackers\":" << r.totalAttackers << ",\"windows\":" << r.windows << ",\"seconds\":" << r.seconds
      << ",\"exactPeakBytes\":" << r.exactPeakBytes << ",\"approxBytes\":" << r.approxBytes
      << ",\"cmsARE\":" << r.cmsAverageRelativeError << ",\"cmsWeightedError\":" << r.cmsWeightedError << ",\"cmsMaxOvercount\":" << r.cmsMaxOvercount
      << ",\"cmsUndercounts\":" << r.cmsUndercounts << ",\"topkMatches\":" << r.topkMatches
      << ",\"trulyNew\":" << r.trulyNewConnections << ",\"bloomMissedNew\":" << r.bloomMissedNew << ",\"exact\":";
    writeDetection(o, r.exact);
    o << ",\"approx\":";
    writeDetection(o, r.approx);
    o << "},\"topExact\":";
    writeTop(o, r.topExact);
    o << ",\"topApprox\":";
    writeTop(o, r.topApprox);
    o << ",\"windowColumns\":[\"index\",\"start\",\"flows\",\"attackFlows\",\"attackersActive\",\"exactAlerts\",\"exactCorrect\",\"approxAlerts\",\"approxCorrect\",\"bloomFill\"],\"windows\":[";
    for (size_t i = 0; i < r.windowList.size(); i++) {
        const WindowSummary& w = r.windowList[i];
        o << (i ? "," : "") << "[" << w.index << "," << std::fixed << std::setprecision(0) << w.start
          << std::defaultfloat << std::setprecision(6) << "," << w.flows << "," << w.attackFlows << "," << w.attackersActive
          << "," << w.exactAlerts << "," << w.exactCorrect << "," << w.approxAlerts << "," << w.approxCorrect << ","
          << std::setprecision(4) << w.bloomFill << std::setprecision(6) << "]";
    }
    o << "],\"alertColumns\":[\"window\",\"ip\",\"reason\",\"value\",\"isAttacker\"],\"exactAlerts\":";
    writeAlerts(o, r.exactAlerts);
    o << ",\"approxAlerts\":";
    writeAlerts(o, r.approxAlerts);
    o << "}\n";
}
