#include "traffic_source.h"
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <sstream>
#include <thread>

double wallSeconds() {
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

bool parseFormat(const std::string& name, LineFormat& out) {
    if (name == "auto") out = LineFormat::Auto;
    else if (name == "csv") out = LineFormat::Csv;
    else if (name == "zeek") out = LineFormat::Zeek;
    else if (name == "tshark") out = LineFormat::Tshark;
    else if (name == "nfdump") out = LineFormat::Nfdump;
    else return false;
    return true;
}

std::string formatName(LineFormat f) {
    switch (f) {
        case LineFormat::Csv: return "csv";
        case LineFormat::Zeek: return "zeek";
        case LineFormat::Tshark: return "tshark";
        case LineFormat::Nfdump: return "nfdump";
        default: return "auto";
    }
}

static std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == '\r') continue;
        if (c == sep) { out.push_back(cur); cur.clear(); }
        else cur += c;
    }
    out.push_back(cur);
    return out;
}

static std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t"), b = s.find_last_not_of(" \t\r");
    return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}

static bool toNumber(const std::string& s, double& v) {
    if (s.empty() || s == "-") return false;
    char* end = nullptr;
    v = std::strtod(s.c_str(), &end);
    return end != nullptr && *end == '\0';
}

static int protoNumber(std::string p) {
    for (char& c : p) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (p == "tcp") return 6;
    if (p == "udp") return 17;
    if (p == "icmp") return 1;
    if (p == "icmp6" || p == "ipv6-icmp") return 58;
    double v;
    return toNumber(p, v) ? static_cast<int>(v) : 0;
}

int LineParser::col(const std::string& name) const {
    for (size_t i = 0; i < columns_.size(); i++)
        if (columns_[i] == name) return static_cast<int>(i);
    return -1;
}

int LineParser::parse(const std::string& raw, Record& rec) {
    std::string line = raw;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (trim(line).empty()) return 0;

    if (format_ == LineFormat::Auto) {                       // decide from the first line
        if (line[0] == '#') format_ = LineFormat::Zeek;
        else if (line.rfind("timestamp,", 0) == 0) { format_ = LineFormat::Csv; return 0; }
        else if (line.find("ts,") == 0 && line.find(",sa,") != std::string::npos) format_ = LineFormat::Nfdump;
        else format_ = LineFormat::Csv;
    }
    switch (format_) {
        case LineFormat::Zeek: return parseZeek(line, rec);
        case LineFormat::Tshark: return parseTshark(line, rec);
        case LineFormat::Nfdump: return parseNfdump(line, rec);
        default:
            if (line.rfind("timestamp,", 0) == 0) return 0;  // header
            return parseLine(line, rec) ? 1 : -1;
    }
}

int LineParser::parseZeek(const std::string& line, Record& rec) {
    if (line[0] == '#') {
        if (line.rfind("#fields", 0) == 0) {
            columns_ = split(line, '\t');
            columns_.erase(columns_.begin());                // drop "#fields"
        }
        return 0;
    }
    if (columns_.empty()) return -1;
    std::vector<std::string> f = split(line, '\t');
    int cts = col("ts"), csrc = col("id.orig_h"), cdst = col("id.resp_h"), cport = col("id.resp_p"),
        cproto = col("proto"), cob = col("orig_bytes"), crb = col("resp_bytes");
    if (cts < 0 || csrc < 0 || cdst < 0 || static_cast<int>(f.size()) < static_cast<int>(columns_.size())) return -1;
    double ts, port = 0, ob = 0, rb = 0;
    if (!toNumber(f[cts], ts)) return -1;
    if (cport >= 0) toNumber(f[cport], port);
    if (cob >= 0) toNumber(f[cob], ob);
    if (crb >= 0) toNumber(f[crb], rb);
    if (f[csrc].empty() || f[cdst].empty() || f[csrc] == "-" || port < 0 || port > 65535) return -1;
    rec.timestamp = ts;
    rec.src = f[csrc];
    rec.dst = f[cdst];
    rec.dstPort = static_cast<int>(port);
    rec.protocol = cproto >= 0 ? protoNumber(f[cproto]) : 0;
    rec.bytes = static_cast<long long>(ob + rb);
    rec.label = 2;
    return 1;
}

int LineParser::parseTshark(const std::string& line, Record& rec) {
    // time,src,dst,tcp_dport,udp_dport,proto,length
    std::vector<std::string> f = split(line, ',');
    if (f.size() < 7) return -1;
    double ts, proto, len, port = 0;
    if (!toNumber(trim(f[0]), ts) || !toNumber(trim(f[6]), len)) return -1;
    std::string src = trim(f[1]), dst = trim(f[2]);
    if (src.empty() || dst.empty()) return 0;               // not an IPv4 packet: skip quietly
    if (!toNumber(trim(f[3]), port)) toNumber(trim(f[4]), port);
    if (!toNumber(trim(f[5]), proto)) proto = 0;
    if (port < 0 || port > 65535) return -1;
    rec.timestamp = ts;
    rec.src = src;
    rec.dst = dst;
    rec.dstPort = static_cast<int>(port);
    rec.protocol = static_cast<int>(proto);
    rec.bytes = static_cast<long long>(len);
    rec.label = 2;
    return 1;
}

static bool parseDateTime(const std::string& s, double& out) {
    // "2026-01-15 13:00:00" or "2026-01-15 13:00:00.123" (UTC)
    int Y, M, D, h, m;
    double sec;
    if (std::sscanf(s.c_str(), "%d-%d-%d %d:%d:%lf", &Y, &M, &D, &h, &m, &sec) != 6) return false;
    // days from civil (Howard Hinnant's algorithm), no time zone involved
    Y -= M <= 2;
    long era = (Y >= 0 ? Y : Y - 399) / 400;
    long yoe = Y - era * 400;
    long doy = (153 * (M + (M > 2 ? -3 : 9)) + 2) / 5 + D - 1;
    long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    long days = era * 146097 + doe - 719468;
    out = days * 86400.0 + h * 3600.0 + m * 60.0 + sec;
    return true;
}

int LineParser::parseNfdump(const std::string& line, Record& rec) {
    std::vector<std::string> f = split(line, ',');
    if (columns_.empty() || (f.size() > 2 && trim(f[0]) == "ts")) {   // header line
        columns_.clear();
        for (auto& c : f) columns_.push_back(trim(c));
        return 0;
    }
    if (line.rfind("Summary", 0) == 0 || line.rfind("flows", 0) == 0) return 0;
    int cts = col("ts"), csa = col("sa"), cda = col("da"), cdp = col("dp"), cpr = col("pr"), cby = col("ibyt");
    if (cts < 0 || csa < 0 || cda < 0 || static_cast<int>(f.size()) <= cts) return 0;  // trailing summary block
    double ts, port = 0, bytes = 0;
    if (!toNumber(trim(f[cts]), ts) && !parseDateTime(trim(f[cts]), ts)) return 0;
    if (cdp >= 0 && cdp < static_cast<int>(f.size())) toNumber(trim(f[cdp]), port);
    if (cby >= 0 && cby < static_cast<int>(f.size())) toNumber(trim(f[cby]), bytes);
    std::string src = trim(f[csa]), dst = trim(f[cda]);
    if (src.empty() || dst.empty() || port < 0 || port > 65535) return -1;
    rec.timestamp = ts;
    rec.src = src;
    rec.dst = dst;
    rec.dstPort = static_cast<int>(port);
    rec.protocol = (cpr >= 0 && cpr < static_cast<int>(f.size())) ? protoNumber(trim(f[cpr])) : 0;
    rec.bytes = static_cast<long long>(bytes);
    rec.label = 2;
    return 1;
}

// ---------- sources ----------
ReplaySource::ReplaySource(const std::string& path, LineFormat f, double speed, const std::atomic<bool>* stop)
    : in_(path), opened_(static_cast<bool>(in_)), path_(path), parser_(f), speed_(speed), stop_(stop) {}

bool ReplaySource::next(Record& rec) {
    std::string line;
    while (std::getline(in_, line)) {
        if (stop_ && stop_->load()) return false;
        lines++;
        int r = parser_.parse(line, rec);
        if (r < 0) { badLines++; continue; }
        if (r == 0) continue;
        if (speed_ > 0) {                                   // pace to the records' own clock
            if (!started_) { started_ = true; firstTs_ = rec.timestamp; wallStart_ = wallSeconds(); }
            double due = wallStart_ + (rec.timestamp - firstTs_) / speed_;
            while (wallSeconds() < due) {
                if (stop_ && stop_->load()) return false;
                double wait = due - wallSeconds();
                std::this_thread::sleep_for(std::chrono::duration<double>(wait > 0.05 ? 0.05 : (wait > 0 ? wait : 0)));
            }
        }
        return true;
    }
    return false;
}

std::string ReplaySource::describe() const {
    std::ostringstream o;
    o << "replay " << path_ << " (" << formatName(parser_.format()) << ", "
      << (speed_ > 0 ? std::to_string(speed_).substr(0, 5) + "x real time" : std::string("full speed")) << ")";
    return o.str();
}

FollowSource::FollowSource(const std::string& path, LineFormat f, const std::atomic<bool>* stop, bool fromStart)
    : in_(path), opened_(static_cast<bool>(in_)), path_(path), parser_(f), stop_(stop) {
    if (!fromStart && in_) in_.seekg(0, std::ios::end);
}

bool FollowSource::next(Record& rec) {
    while (true) {
        if (stop_ && stop_->load()) return false;
        std::string chunk;
        if (std::getline(in_, chunk)) {
            if (in_.eof()) {                                 // half-written last line: keep it for later
                partial_ += chunk;
                in_.clear();
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
                continue;
            }
            std::string line = partial_ + chunk;
            partial_.clear();
            lines++;
            int r = parser_.parse(line, rec);
            if (r < 0) { badLines++; continue; }
            if (r == 0) continue;
            return true;
        }
        in_.clear();                                         // end of file for now: wait for more
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
}

std::string FollowSource::describe() const { return "follow " + path_ + " (" + formatName(parser_.format()) + ")"; }

StreamSource::StreamSource(std::istream& in, LineFormat f, const std::atomic<bool>* stop)
    : in_(in), parser_(f), stop_(stop) {}

bool StreamSource::next(Record& rec) {
    std::string line;
    while (std::getline(in_, line)) {
        if (stop_ && stop_->load()) return false;
        lines++;
        int r = parser_.parse(line, rec);
        if (r < 0) { badLines++; continue; }
        if (r == 0) continue;
        return true;
    }
    return false;
}

std::string StreamSource::describe() const { return "stdin (" + formatName(parser_.format()) + ")"; }

// ---------- reorder buffer (binary min-heap by timestamp) ----------
ReorderSource::ReorderSource(TrafficSource& inner, size_t capacity)
    : inner_(inner), capacity_(capacity < 1 ? 1 : capacity) {
    heap_.reserve(capacity_);
}

void ReorderSource::siftUp(size_t i) {
    while (i > 0) {
        size_t parent = (i - 1) / 2;
        if (heap_[parent].timestamp <= heap_[i].timestamp) break;
        std::swap(heap_[parent], heap_[i]);
        i = parent;
    }
}

void ReorderSource::siftDown(size_t i) {
    size_t n = heap_.size();
    while (true) {
        size_t l = 2 * i + 1, r = l + 1, m = i;
        if (l < n && heap_[l].timestamp < heap_[m].timestamp) m = l;
        if (r < n && heap_[r].timestamp < heap_[m].timestamp) m = r;
        if (m == i) break;
        std::swap(heap_[m], heap_[i]);
        i = m;
    }
}

bool ReorderSource::next(Record& rec) {
    Record incoming;
    while (!innerDone_ && heap_.size() < capacity_) {     // keep the buffer full
        if (!inner_.next(incoming)) { innerDone_ = true; break; }
        heap_.push_back(incoming);
        siftUp(heap_.size() - 1);
    }
    lines = inner_.lines;
    badLines = inner_.badLines;
    if (heap_.empty()) return false;
    rec = heap_[0];                                       // earliest timestamp in the buffer
    heap_[0] = heap_.back();
    heap_.pop_back();
    if (!heap_.empty()) siftDown(0);
    return true;
}

std::string ReorderSource::describe() const {
    return inner_.describe() + ", reorder buffer " + std::to_string(capacity_);
}
