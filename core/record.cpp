#include "record.h"
#include <cstdlib>
#include <cerrno>

// Reads a whole number from text. Returns false if the text is not a clean number.
static bool toLong(const std::string& text, long& value) {
    if (text.empty()) return false;
    char* end = nullptr;
    errno = 0;
    value = std::strtol(text.c_str(), &end, 10);
    return errno == 0 && end != nullptr && *end == '\0';
}

static bool toLongLong(const std::string& text, long long& value) {
    if (text.empty()) return false;
    char* end = nullptr;
    errno = 0;
    value = std::strtoll(text.c_str(), &end, 10);
    return errno == 0 && end != nullptr && *end == '\0';
}

static bool toDouble(const std::string& text, double& value) {
    if (text.empty()) return false;
    char* end = nullptr;
    errno = 0;
    value = std::strtod(text.c_str(), &end);
    return errno == 0 && end != nullptr && *end == '\0';
}

bool parseLine(const std::string& line, Record& rec) {
    // Split on commas into exactly 7 fields
    std::string field[7];
    int count = 0;
    std::string current;
    for (size_t i = 0; i < line.size(); i++) {
        char c = line[i];
        if (c == '\r') continue;
        if (c == ',') {
            if (count >= 7) return false;
            field[count++] = current;
            current.clear();
        } else {
            current += c;
        }
    }
    if (count != 6) return false;          // 6 commas means 7 fields
    field[6] = current;

    long port, proto, label;
    long long bytes;
    if (!toDouble(field[0], rec.timestamp)) return false;
    if (field[1].empty() || field[2].empty()) return false;
    if (!toLong(field[3], port) || port < 0 || port > 65535) return false;
    if (!toLong(field[4], proto) || proto < 0) return false;
    if (!toLongLong(field[5], bytes) || bytes < 0) return false;
    if (!toLong(field[6], label) || (label < 0 || label > 2)) return false;

    rec.src = field[1];
    rec.dst = field[2];
    rec.dstPort = static_cast<int>(port);
    rec.protocol = static_cast<int>(proto);
    rec.bytes = bytes;
    rec.label = static_cast<int>(label);
    return true;
}
