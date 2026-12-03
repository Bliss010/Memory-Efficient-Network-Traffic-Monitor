#include "json.h"
#include <cmath>
#include <cstdio>

std::string Json::escape(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 2);
    for (unsigned char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    o += buf;
                } else {
                    o += static_cast<char>(c);
                }
        }
    }
    return o;
}

void Json::comma() {
    if (needComma_) out_ << ',';
    needComma_ = true;
}

Json& Json::beginObject() { comma(); out_ << '{'; needComma_ = false; return *this; }
Json& Json::endObject() { out_ << '}'; needComma_ = true; return *this; }
Json& Json::beginArray() { comma(); out_ << '['; needComma_ = false; return *this; }
Json& Json::endArray() { out_ << ']'; needComma_ = true; return *this; }
Json& Json::key(const std::string& k) { comma(); out_ << '"' << escape(k) << "\":"; needComma_ = false; return *this; }
Json& Json::value(const std::string& s) { comma(); out_ << '"' << escape(s) << '"'; return *this; }
Json& Json::value(const char* s) { return value(std::string(s)); }
Json& Json::value(long long n) { comma(); out_ << n; return *this; }
Json& Json::value(bool b) { comma(); out_ << (b ? "true" : "false"); return *this; }
Json& Json::null() { comma(); out_ << "null"; return *this; }
Json& Json::raw(const std::string& json) { comma(); out_ << json; return *this; }

Json& Json::value(double d) {
    comma();
    if (!std::isfinite(d)) { out_ << "null"; return *this; }
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%.16g", d);   // enough digits for epoch timestamps with microseconds
    out_ << buf;
    return *this;
}
